# Ramsey Homelab Tools

**Portable security and systems tools for Windows. No installation required.**

---

## Who made this and why

I'm Aaron. I'm an IT professional, not a programmer. I hold a CCNA, CCNP, CompTIA A+ and Network+, and I work in IT day to day. I run a homelab at home and I kept finding myself wishing I had a portable toolkit I could throw on a USB and run on any Windows machine without installing anything or jumping through hoops.

So I built one.

I'm not a developer. These tools were built with significant help from AI (Claude, specifically), and I want to be upfront about that. I understand what the scripts do, I tested and iterated on them, and I stand behind them, but I didn't write every line from scratch and I'm not going to pretend otherwise.

The goal was simple: useful tools, professional output, zero install, runs anywhere. If that sounds useful to you, great. If you want to contribute improvements, even better. That's exactly why this is public.

The eventual plan for NST (the Network Scan Tool) is to charge a small amount (somewhere in the $5-10 range). Not to make a living, but to fund expanding my homelab so I can keep learning and building. Everything else stays free.

---

## Tools

| Tool | Description | Status |
|------|-------------|--------|
| **SST** — Security Scan Tool | General purpose security scanner. Processes, startup entries, scheduled tasks, network connections, installed programs, Defender quick scan, temp cleanup. | Free |
| **AST** — Advanced Scan Tool | Corporate-grade scanner with 4-mode confidence-based remediation. Live MalwareBazaar hash lookup, open port audit, local admin audit. | Advanced |
| **SCT** — Storage Cleanup Tool | Fast disk cleanup. Temp files, Recycle Bin, Downloads folder. | Free |
| **NST** — Network Scan Tool | Ping sweep, rogue device detection, VLAN scanning. | Coming Soon |

---

## Getting Started

1. Download the latest release from the [Releases](../../releases) page
2. Extract to a USB drive — keep the folder structure intact
3. Plug the USB into a Windows 10/11 machine
4. Right-click the `.bat` launcher for the tool you want → **Run as Administrator**
5. Follow the prompts
6. Reports are saved to the `Reports\` folder inside each tool's directory on the USB

No software needs to be installed on the target machine. Each tool handles the PowerShell execution policy automatically.

---

## Requirements

- Windows 10 or Windows 11
- PowerShell 5.1 (ships with every Windows 10/11 machine)
- Administrator privileges
- Internet access optional — required only for AST's live MalwareBazaar hash updates

---

## AST — MalwareBazaar API Key

The Advanced Scan Tool uses MalwareBazaar for live malware hash lookups. A free API key is required.

1. Register at https://auth.abuse.ch
2. Copy your Auth Key from your profile
3. On the first run of AST, paste your key when prompted — it will be saved to config.txt on the USB

---

## Versioning

| Version | Notes |
|---------|-------|
| v0.2 | AST live hash lookup via MalwareBazaar, HTML report fixes |
| v0.1 | Initial release — SST, AST, SCT |

---

## Contributing

Contributions are welcome on the free tools (SST and SCT). Please read CONTRIBUTING.md before submitting a pull request.

If you're an actual developer and you see something that could be done better, please say so. That's the whole point of putting this out there.

---

## A note on AI

These tools were built with significant AI assistance. I used Claude to help write, debug, and iterate on the PowerShell scripts throughout development. I'm being transparent about this because I think the community deserves to know, and because I think pretending otherwise would be dishonest.

What I bring to this project is IT knowledge, real-world testing, and a clear idea of what these tools need to do. What AI brought is the ability to turn that into working code faster than I could have done alone. The combination works. Make of that what you will.

---

## License

- **SST and SCT** — MIT License. Free to use, modify, and distribute.
- **AST** — Source available for personal/non-commercial use. See LICENSE-AST.md for details.
- **NST** — License TBD at release.

---

## Author

Built by Aaron Ramsey — https://ramseyhomelab.live
