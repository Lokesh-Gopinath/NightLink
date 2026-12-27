# File transfers

File transfers are available in a one-to-one encrypted chat. Enter `/file`
followed by a path:

```text
/file C:\Users\you\Documents\photo.jpg
```

You can paste a Windows “Copy as path” value with surrounding double quotes:

```text
/file "C:\Users\you\Documents\project notes.txt"
```

Unquoted paths containing spaces are accepted too. The recipient sees the
filename and size and can enter `accept` (or `a`) to receive it, or `reject`
(or `r`) to decline. Offers expire after 60 seconds.

Transfers are limited to 100 MB, sent over the encrypted session, and checked
with SHA-256 after receipt. Received files go to the operating system's
Downloads directory; `downloads` shows the resolved path and file count.
Existing files are not overwritten; NightLink chooses a unique filename.
Only accept files from people you trust.
