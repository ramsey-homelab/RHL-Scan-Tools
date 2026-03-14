# Contributing to Ramsey Homelab Tools

Thanks for your interest in contributing. Contributions are welcome on the free tools — **SST** and **SCT**. AST is not open for external contributions at this time.

---

## What you can contribute

- **Bug fixes** — Something broken? Open an issue or submit a fix.
- **Expanded malware name lists** — Additional process names to flag in SST.
- **Expanded bloatware lists** — Software that should be flagged in the installed programs scan.
- **PS 5.1 compatibility fixes** — If something doesn't work on standard Windows PowerShell 5.1, that's a bug worth fixing.
- **Documentation improvements** — Clearer guide wording, better examples.
- **Report formatting improvements** — HTML/CSS fixes for the report output.

## What is out of scope

- Changes to AST — AST is not open for external contributions.
- Features that add external dependencies or require software to be installed on the target machine. The zero-install requirement is non-negotiable.
- Changes that break PS 5.1 compatibility.
- Adding telemetry, analytics, or any form of data collection.

---

## How to contribute

1. **Fork the repository** and create a new branch from `main`:
   ```
   git checkout -b fix/your-fix-name
   ```

2. **Make your changes.** Keep them focused — one fix or feature per pull request.

3. **Test on PowerShell 5.1.** Open PowerShell (not PowerShell 7) and verify your changes work correctly. This is the version that ships on Windows 10/11 and is the target environment.

4. **Submit a Pull Request** against the `main` branch with a clear description of:
   - What the change does
   - Why it's needed
   - How you tested it

---

## Code style

- Match the existing formatting and style of the scripts
- Use meaningful variable names
- Comment anything non-obvious
- No em dashes or special Unicode characters in scripts — PS 5.1 encoding issues
- All user-facing strings should be clear and professional

---

## Reporting bugs

Open a GitHub issue with:
- The tool and version
- The Windows version and PowerShell version (`$PSVersionTable`)
- Steps to reproduce
- What you expected vs what happened
- Any error output from the console

---

## Questions

Open a GitHub issue with the `question` label or reach out via [ramseyhomelab.live](https://ramseyhomelab.live).
