// `pick` is exported, but the library refers to it only through a hidden
// alias, so the original has IRELATIVE relocations for those references and
// both calls return 1. If the rewritten library referred to `pick` instead,
// the executable's `pick` (99) would be called, or the resolver would run at
// the first call, after `main` sets `ready` (2).

int ready; // main sets this before its first call

static int impl_at_load(void)
{
    return 1;
}

static int impl_after_load(void)
{
    return 2;
}

static void *resolve(void)
{
    return ready ? (void *)impl_after_load : (void *)impl_at_load;
}

int pick(void) __attribute__((ifunc("resolve")));

extern __typeof(pick) pick_local __attribute__((alias("pick"), visibility("hidden")));

int (*volatile pick_ptr)(void) = pick_local;

int call_pick_ptr(void)
{
    return pick_ptr();
}
