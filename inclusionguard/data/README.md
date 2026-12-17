# Included wordlists

These are short, low-impact **candidate-name** lists, not exploit payload collections.

- `inclusion-parameters.txt`: possible application parameter names that may carry a file, template, page, or remote resource. The scanner substitutes only the explicit benign canary configured by the site owner.
- `safe-endpoints.txt`: common same-origin application routes useful for limited discovery. These routes are only probed when `--discover-paths` is supplied.

Do not paste third-party LFI/RFI traversal payload collections into this scanner. Its verifier is deliberately designed around a known canary path and a controlled HTTPS canary resource.


## LFI canary list

lfi-safe-canaries.txt contains traversal syntax and encoding variants with only two approved placeholders: {{UNIX_CANARY}} expands to etc/hostname, and {{WINDOWS_CANARY}} expands to Windows/win.ini. The loader rejects unknown list names, unknown placeholders, absolute paths, and entries without a supported canary placeholder.

These are curated original entries informed by the OWASP Web Security Testing Guide, not copied wholesale from SecLists or other third-party payload collections.

References:
- OWASP WSTG File Inclusion: https://wstg.owasp.org/latest/11-Injection/05.1-File_Inclusion/
- OWASP WSTG Directory Traversal and File Include: https://wstg.owasp.org/latest/09-Authorization/01-Directory_Traversal_File_Include/
- SecLists (MIT-licensed reference collection): https://github.com/danielmiessler/SecLists
