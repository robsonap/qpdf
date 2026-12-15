#include <qpdf/QPDFJob.hh>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <stdexcept>
#ifndef _WIN32
# include <unistd.h>
#endif

// Show whether a file can be opened with the given mode.
static void
try_open(char const* what, char const* filename, char const* mode)
{
    FILE* f = fopen(filename, mode);
    std::cout << what << ": ";
    if (f) {
        fclose(f);
        std::cout << "allowed\n";
    } else if (errno == EACCES) {
        std::cout << "denied\n";
    } else {
        std::cout << strerror(errno) << '\n';
    }
}

int
main()
{
    QPDFJob j;
    j.config()->inputFile("input.pdf")->outputFile("a.pdf")->sandbox()->checkConfiguration();
    std::unique_ptr<QPDF> pdf;
    try {
        pdf = j.createQPDF();
    } catch (std::runtime_error& e) {
        // Not Linux, or a kernel without Landlock.
        std::cout << "sandbox: skipped: " << e.what() << '\n';
        return 0;
    }

    try_open("read input", "input.pdf", "rb");
    try_open("read other file", "private", "rb");
    try_open("write other file", "private", "r+b");
    try_open("create file next to output", "b.pdf", "wb");
#ifndef _WIN32
    // If the exec succeeds, the output so far is what shows the failure.
    std::cout.flush();
    execl("/bin/sh", "sh", "-c", "true", nullptr);
    std::cout << "run program: " << (errno == EACCES ? "denied" : strerror(errno)) << '\n';
#endif

    j.writeQPDF(*pdf);
    try_open("read output", "a.pdf", "rb");
    std::cout << "sandbox: end of tests\n";
    return 0;
}
