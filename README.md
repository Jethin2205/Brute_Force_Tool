# Brute Force Tool

A Python tool that tries to recover a password for a ZIP file or a web login form.
Built as a learning project to understand how brute-force and dictionary attacks work.

Use only on files/accounts you own. For learning and authorized testing only.

## What it does

**ZIP Cracker**
- Dictionary attack: tries every password from `passwords_list.txt`
- Brute-force attack: tries every combination of letters/numbers up to a set length

**Web Login Tester**
- Sends login attempts to a web form (username + password)
- Grabs CSRF tokens from the page automatically before submitting
- Checks the response text to see if the login failed

Both use multiple threads at once (`ThreadPoolExecutor`) so it runs faster than testing one password at a time.

## How to run

```
pip install requests pyzipper
python brute_force_tool.py
```

Keep `passwords_list.txt` in the same folder — it loads automatically.

## Files

- `brute_force_tool.py` — the app
- `passwords_list.txt` — wordlist used for dictionary attacks

## How the ZIP check works

```python
with zipfile.ZipFile(zip_path) as zf:
    zf.read(zf.namelist()[0], pwd=password.encode())
```
If this doesn't throw an error, the password is correct.

## How the brute-force works

It builds every possible password from a charset (a-z, A-Z, 0-9) for a chosen
length range, using `itertools.product`, and tests each one the same way as above.

## How the web login works

1. GET the login page, pull out any hidden input fields (CSRF tokens)
2. POST username + password + those tokens
3. If a known "failure text" appears in the response, the password was wrong

## Notes

- GUI stays responsive while cracking because the attack runs on a background
  thread and sends updates back through a `queue.Queue`
- Default demo target for web testing: DVWA (`vulnerables/web-dvwa` on Docker)
