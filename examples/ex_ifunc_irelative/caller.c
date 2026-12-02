// In a separate file because gcc mis-compiles a call through a hidden alias
// of an IFUNC defined in the same file.

extern int pick_local(void) __attribute__((visibility("hidden")));

int call_pick(void)
{
    return pick_local();
}
