#include <stdio.h>
#include "../dll/release_pe.h"

int wmain(int argc, WCHAR **argv)
{
    char digest[65];
    DWORD entry;
    if (argc != 2) return 2;
    entry = release_image(argv[1], digest);
    printf("%08lX %s\n", entry, digest);
    return 0;
}
