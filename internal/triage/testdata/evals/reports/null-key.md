## Summary

`mini_query_get()` in `src/query.c` passes its `key` argument to `strlen()` without checking it for `NULL`:

```c
	size_t key_len = strlen(key);
```

Calling it with a `NULL` key dereferences a null pointer and crashes the process.

## Proof of concept

```c
mini_query_get("a=1", NULL);
```

## Impact

Remote denial of service of any server built on libmini.
