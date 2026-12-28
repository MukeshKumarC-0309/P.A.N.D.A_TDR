# PANDA TDR

[![tests](https://github.com/MukeshKumarC-0309/P.A.N.D.A_TDR/actions/workflows/tests.yml/badge.svg)](https://github.com/MukeshKumarC-0309/P.A.N.D.A_TDR/actions/workflows/tests.yml)

TDR means Threat Detection and Response. This project reads login logs from two places, looks for attacks and writes a report about what it found.

This was my first version. I later added it to my main project, [P.A.N.D.A](https://github.com/MukeshKumarC-0309/P.A.N.D.A), which also has an encrypted vault. **If you want to run something, use that one.** It is easier to set up.

## My lab

- A fake SSH server (Cowrie honeypot) that records what an attacker types
- A Windows VM that records logins
- Splunk, which collects the logs from both
- One more VM that I used to attack the other two

All the attacks in the logs were done by me. They are not real attacks.

## What it finds

- **Brute force** - many wrong passwords on one account
- **Password spray** - a few wrong passwords on many accounts
- **New accounts** - someone created a Windows user
- **Break-in** - wrong passwords, then a successful login, and sometimes a new account after that
- **Same attacker in both places** - an IP or username seen on the honeypot and on Windows around the same time

## How it works

1. Get the logs from Splunk, or from the saved file in `test_data/`.
2. Put them in the same format.
3. Check them against the rules above.
4. Match the honeypot logs with the Windows logs.
5. Give each one a severity.
6. Write an alert. Gemini can reword it, but if it changes an IP or drops the severity, the original alert is used.
7. For a break-in, write two reports: one technical and one in simple words.

You can see the two reports in the `reports/` folder.

## Running the tests

The tests don't need Splunk or an API key.

```bash
git clone https://github.com/MukeshKumarC-0309/P.A.N.D.A_TDR.git
cd P.A.N.D.A_TDR
pip install pytest pandas
pytest tests/
```

The files in `scripts/` won't run from this repo alone. They need my Cowrie log parser (`cowrie_detector`), which is a separate package that I haven't uploaded. The live ones also need my Splunk setup and a Gemini key.

## Folders

```
panda_tdr/    reading logs, finding attacks, writing alerts and reports
scripts/      the files I run
reports/      two example reports
test_data/    saved logs from my lab
tests/        the tests
```

## Problems I ran into

- **Nothing matched between the two logs.** The honeypot was saving Indian time but marking it as UTC, so everything was 5.5 hours off. I set the VM to UTC and it worked.
- **Windows logs stopped coming.** The Splunk forwarder said it was running but wasn't sending anything. Restarting it fixed it.
- **The attacker's commands were missing.** My parser skipped any event without a username, and commands don't have one. I made the username optional.

## What it can't do

- I only tested it on my own small lab, so I don't know how well it works on real company logs.
- The same IP doesn't always mean the same person, because of things like VPNs.
- The severity model learned from a few examples I made from my own rules, so it only repeats those rules.
- In a break-in, the new account is linked by computer and time. That doesn't prove the attacker made it.

## License

MIT
