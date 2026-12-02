// `api` is exported, but `api_ptr` refers to it through a hidden alias, so
// the original has a RELATIVE relocation for it and `call_api_ptr` returns 1.
// If the rewritten library referred to `api` instead, the executable's `api`
// (99) would be called.

int api(void)
{
    return 1;
}

extern __typeof(api) api_local __attribute__((alias("api"), visibility("hidden")));

int (*volatile api_ptr)(void) = api_local;

int call_api_ptr(void)
{
    return api_ptr();
}
