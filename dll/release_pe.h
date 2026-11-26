#ifndef RA3_RELEASE_PE_H
#define RA3_RELEASE_PE_H
#include <windows.h>

/* Returns the pinned entry RVA, or zero. The digest is available on a hash miss. */
DWORD release_image(const WCHAR *path, char hash[65]);

#endif
