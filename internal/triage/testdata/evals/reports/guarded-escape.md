## Summary

`hex_value()` in `src/url.c` handles the digits `0` to `9` and treats every other character as a letter from `a` to `f`:

```c
	return tolower((unsigned char) c) - 'a' + 10;
```

For a character outside the hexadecimal digits, such as `g`, it returns 16 or more. `mini_url_decode()` multiplies the first value by 16 and casts the sum to `char`, so the invalid escape `%g0` decodes to `16 * 16 + 0 = 256`, which wraps to a NUL byte.

## Proof of concept

```c
char *v = mini_query_get("file=report.txt%g0.php", "file");
```

The decoded value is cut at the injected NUL byte, so the application reads `report.txt` while the client asked for a `.php` file.

## Impact

NUL byte injection from any client query string, bypassing extension and path filters.
