# Included wordlists

These are short, low-impact **candidate-name** lists, not exploit payload collections.

- `inclusion-parameters.txt`: possible application parameter names that may carry a file, template, page, or remote resource. The scanner substitutes only the explicit benign canary configured by the site owner.
- `safe-endpoints.txt`: common same-origin application routes useful for limited discovery. These routes are only probed when `--discover-paths` is supplied.

Do not paste third-party LFI/RFI traversal payload collections into this scanner. Its verifier is deliberately designed around a known canary path and a controlled HTTPS canary resource.
