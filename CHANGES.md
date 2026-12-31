# Changes in this version (2026-12-16)

1. `confparse.py` — **built-in address "all"**: FortiOS omits default values, so `all` appears as `edit "all"`
   with no `subnet` line. It was read as an empty address (rule marked opaque, flagged `empty-address:all`).
   It is now the whole IPv4 space. This reduced the number of rules wrongly marked opaque in real configurations.
2. `detect.py` — **downward redundancy through opaque later rules**: a later opaque rule with the *same action*
   no longer blocks the proof (its certain part shrinks the region, the rest must still be taken over).
   Before, some redundant rules were missed.
3. `device.py` — `parse_cli_lookup`, `routing_from_conf`, `egress_of`, `cli_to_answers_csv`: import the pasted output of
   `diagnose firewall iprope lookup …` (verified on FortiGate-30G, FortiOS 7.6.7 build 3704) as an E1 answers CSV.
   Flows the device does not evaluate (return code -49) are excluded and reported as outside the model's domain.
   Interfaces with no active link (tunnel with absent peer, unused FortiLink) can be declared with `down=[...]`.
4. Version text: FortiOS 8.0 → the verified CLI lookup is on 7.6.7; REST remains unverified.
5. Tests: 14 (two added: CLI parser, default `all` address).


## 2026-12-17 — Word report of the proposals (Arabic or English)
- New `fwreduce/docx_report.py` (pure Python, no new dependency): `proposals_docx(name, ps, reduction, lang)`.
- Reduce & verify page: two buttons "Proposals report (Word)" — العربية / English. Endpoint:
  `GET /api/fw/<name>/export/proposals?lang=ar|en` (after running Reduce & verify).
- The report states that the program proposes only and the administrator decides; lists only the policies
  proposed for removal/merge, with interfaces, addresses, service, how each was verified, and the logging impact.
  Advisory items (decision unchanged but a setting such as logging would be lost) are listed separately and not counted.
- Tests: 15.
