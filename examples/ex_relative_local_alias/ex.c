#include <stdio.h>

int call_api_ptr(void);

// Interposes on the `api` exported by fun.so (the executable is linked with
// -rdynamic so that this definition is visible to the dynamic linker).
int api(void)
{
    return 99;
}

int main(void)
{
    printf("call_api_ptr=%d\n", call_api_ptr());
    return 0;
}
