// Include qpdf-config.h first so off_t is guaranteed to have the right size.
#include <qpdf/qpdf-config.h>

#include <qpdf/QPDFJob_private.hh>

#include <qpdf/QPDFSystemError.hh>

#include <stdexcept>
#include <string>

#ifdef HAVE_LINUX_LANDLOCK_H
# include <linux/landlock.h>
# include <sys/syscall.h>
# if defined(SYS_landlock_create_ruleset) && defined(LANDLOCK_CREATE_RULESET_VERSION)
#  define QPDF_USE_LANDLOCK 1
# endif
#endif

#ifdef QPDF_USE_LANDLOCK
# include <cerrno>
# include <fcntl.h>
# include <filesystem>
# include <sys/prctl.h>
# include <sys/stat.h>
# include <unistd.h>

// Values from newer kernel headers, so that older headers still build.
# ifndef LANDLOCK_ACCESS_FS_REFER
#  define LANDLOCK_ACCESS_FS_REFER (1ULL << 13)
# endif
# ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#  define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)
# endif
# ifndef LANDLOCK_ACCESS_FS_IOCTL_DEV
#  define LANDLOCK_ACCESS_FS_IOCTL_DEV (1ULL << 15)
# endif
# ifndef LANDLOCK_ACCESS_NET_BIND_TCP
#  define LANDLOCK_ACCESS_NET_BIND_TCP (1ULL << 0)
#  define LANDLOCK_ACCESS_NET_CONNECT_TCP (1ULL << 1)
# endif
# ifndef LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
#  define LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET (1ULL << 0)
#  define LANDLOCK_SCOPE_SIGNAL (1ULL << 1)
# endif

namespace
{
    // The ruleset attribute as of Landlock ABI 6. Older kernels are given a prefix of it.
    struct RulesetAttr
    {
        uint64_t handled_access_fs;
        uint64_t handled_access_net;
        uint64_t scoped;
    };

    // Rights that can be granted on a regular file.
    constexpr uint64_t file_read = LANDLOCK_ACCESS_FS_READ_FILE;
    // Output files are opened for reading as well as writing.
    constexpr uint64_t file_write =
        LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE;

    class Sandbox
    {
      public:
        Sandbox()
        {
            long abi =
                syscall(SYS_landlock_create_ruleset, nullptr, 0, LANDLOCK_CREATE_RULESET_VERSION);
            if (abi < 0) {
                throw QPDFSystemError("--sandbox: Landlock is not available", errno);
            }
            handled = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE |
                LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR |
                LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE |
                LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR |
                LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_SOCK |
                LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK |
                LANDLOCK_ACCESS_FS_MAKE_SYM;
            if (abi >= 2) {
                handled |= LANDLOCK_ACCESS_FS_REFER;
            }
            if (abi >= 3) {
                handled |= LANDLOCK_ACCESS_FS_TRUNCATE;
            }
            if (abi >= 5) {
                handled |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
            }
            RulesetAttr attr{handled, 0, 0};
            size_t attr_size = sizeof(attr.handled_access_fs);
            if (abi >= 4) {
                // qpdf makes no network connections.
                attr.handled_access_net =
                    LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP;
                attr_size += sizeof(attr.handled_access_net);
            }
            if (abi >= 6) {
                attr.scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL;
                attr_size += sizeof(attr.scoped);
            }
            fd = static_cast<int>(syscall(SYS_landlock_create_ruleset, &attr, attr_size, 0));
            if (fd < 0) {
                throw QPDFSystemError("--sandbox: unable to create Landlock ruleset", errno);
            }
        }

        Sandbox(Sandbox const&) = delete;
        Sandbox& operator=(Sandbox const&) = delete;

        ~Sandbox()
        {
            close(fd);
        }

        // Allow access to the file path. If dir is true, path may also be a directory, and access
        // is then allowed to everything beneath it. A path that can't be opened is skipped: if it
        // is a missing input, qpdf reports that in the usual way when it tries to read it.
        void
        allow(std::string const& path, uint64_t access, bool dir = false)
        {
            landlock_path_beneath_attr pb{};
            pb.allowed_access = access & handled;
            pb.parent_fd = open(path.c_str(), O_PATH | O_CLOEXEC);
            if (pb.parent_fd < 0) {
                return;
            }
            struct stat st;
            if (fstat(pb.parent_fd, &st) != 0 || (S_ISDIR(st.st_mode) && !dir)) {
                close(pb.parent_fd);
                return;
            }
            if (!S_ISDIR(st.st_mode)) {
                // A file only takes rights that apply to files.
                pb.allowed_access &= (file_write | LANDLOCK_ACCESS_FS_IOCTL_DEV);
            }
            int r = static_cast<int>(
                syscall(SYS_landlock_add_rule, fd, LANDLOCK_RULE_PATH_BENEATH, &pb, 0));
            int err = errno;
            close(pb.parent_fd);
            // EBADFD means path is not on a regular file system, as with a pipe given as
            // /dev/stdout. Landlock doesn't restrict opening those.
            if (r != 0 && err != EBADFD) {
                throw QPDFSystemError("--sandbox: unable to add rule for " + path, err);
            }
        }

        // Allow writing a single output file, creating it first if needed, so that no other file
        // in its directory becomes writable.
        void
        allow_output_file(std::string const& path)
        {
            int out = open(path.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0666);
            if (out < 0) {
                throw QPDFSystemError("--sandbox: unable to create " + path, errno);
            }
            close(out);
            allow(path, file_write);
        }

        // Allow creating and writing files beneath the directory that contains path. Used where
        // qpdf decides the output names while it runs.
        void
        allow_output_dir(std::string const& path, uint64_t extra = 0)
        {
            auto dir = std::filesystem::path(path).parent_path();
            allow(
                dir.empty() ? "." : dir.string(),
                file_write | LANDLOCK_ACCESS_FS_MAKE_REG | extra,
                true);
        }

        void
        enforce()
        {
            if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
                throw QPDFSystemError("--sandbox: unable to set no_new_privs", errno);
            }
            if (syscall(SYS_landlock_restrict_self, fd, 0) != 0) {
                throw QPDFSystemError("--sandbox: unable to enforce Landlock ruleset", errno);
            }
        }

      private:
        uint64_t handled;
        int fd;
    };
} // namespace

void
QPDFJob::applySandbox()
{
    Sandbox sb;

    // Libraries and the files they read lazily, such as OpenSSL's configuration and providers,
    // live in system directories. Users' files do not.
    for (auto dir:
         {"/usr", "/etc", "/lib", "/lib32", "/lib64", "/opt", "/nix/store", "/gnu/store"}) {
        sb.allow(dir, LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR, true);
    }
    for (auto dev: {"/dev/urandom", "/dev/arandom", "/dev/random"}) {
        sb.allow(dev, file_read);
    }

    // Input files. inputs.files includes the main input file.
    for (auto const& [name, input]: m->inputs.files) {
        sb.allow(name, file_read);
    }
    if (!m->inputs.encryption_file.empty()) {
        sb.allow(m->inputs.encryption_file, file_read);
    }
    for (auto const* uos: {&m->underlay, &m->overlay}) {
        for (auto const& uo: *uos) {
            sb.allow(uo.filename, file_read);
        }
    }
    for (auto const& to_copy: m->attachments_to_copy) {
        sb.allow(to_copy.path, file_read);
    }
    for (auto const& to_add: m->attachments_to_add) {
        sb.allow(to_add.path, file_read);
    }
    if (!m->update_from_json.empty()) {
        sb.allow(m->update_from_json, file_read);
    }

    // Output files.
    if (m->replace_input) {
        // The temporary file is created next to the input and then renamed over it, and the
        // original is renamed to a backup and removed.
        sb.allow_output_dir(m->infile_name(), LANDLOCK_ACCESS_FS_REMOVE_FILE);
    } else if (m->split_pages) {
        // Output names contain page numbers, which are not known yet.
        auto pattern = m->outfilename.substr(0, m->outfilename.find("%d"));
        sb.allow_output_dir(pattern.empty() ? m->outfilename : pattern);
    } else if (!m->outfilename.empty() && m->outfilename != "-") {
        sb.allow_output_file(m->outfilename);
    }
    if (m->json_stream_data == qpdf_sj_file) {
        // Stream data files are named after the prefix and the object number.
        sb.allow_output_dir(m->json_stream_prefix.empty() ? m->outfilename : m->json_stream_prefix);
    }
    if (!m->w_cfg.linearize_pass1().empty()) {
        sb.allow_output_file(m->w_cfg.linearize_pass1());
    }

    sb.enforce();
}

#else // QPDF_USE_LANDLOCK

void
QPDFJob::applySandbox()
{
    throw std::runtime_error("--sandbox is not supported on this platform");
}

#endif // QPDF_USE_LANDLOCK
