#include <stdio.h>

extern int ready;
int call_pick(void);
int call_pick_ptr(void);

// Interposes on the `pick` exported by fun.so (the executable is linked with
// -rdynamic so that this definition is visible to the dynamic linker).
int pick(void)
{
    return 99;
}

int main(void)
{
    ready = 1;
    printf("call_pick=%d\n", call_pick());
    printf("call_pick_ptr=%d\n", call_pick_ptr());
    return 0;
}
