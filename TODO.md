1. Add support for scanning go toolchain CVEs and remediating them by upgrading go toolchain
2. Handle replace directives.
3. Improve unit testing.
4. Revisit the behavior for error handling i.e. if package download or patching fails , then should we proceed with partial success or fail completely