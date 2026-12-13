# Parser and recurrence dependency request

Core owns approval, packaging and hash locks. Core has now prepared an isolated
project-local test environment with the exact graph below; optional root packaging
remains a separate review candidate. Calendar performed no installation or shared
dependency edits. Do not replace the existing shared timezone helper.

Use maintained parsing libraries rather than implementing an iCalendar grammar.
Proposed pins, verified from public PyPI metadata during this work:

| Package | Wheel SHA256 | Source archive SHA256 |
| --- | --- | --- |
| icalendar==7.3.3 | 8bc797aab033668a20228951b8106f01cdc5f4ceb44f48df9f3a303c5ad4a278 | 816a74360ad679c93d2c1db00a44d30cef490f4c3d8d62e4d0e40bd5d1cd5082 |
| python-dateutil==2.9.0.post0 | a8b2bc7bffae282281c8140a97d3aa9c14da0b136dfe83f850eea9a5f7470427 | 37dd54208da7e1cd875388217d5e00ebd4179249f90fb72437e91a35459a0ad3 |
| six==1.17.0 | 4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274 | ff70335d468e7eb6ec65b95b99d3a2836546063f63acc5171de367e834932a81 |

icalendar7.3.3 requires Python>=3.10, python-dateutil, tzdata>=2025.3 and
typing-extensions~=4.10 below Python3.13. Current frozen root/PWA candidates already
pin tzdata2026.6; the approved isolated environment uses typing-extensions4.16.0.
Core must reconcile the full resolver
result and cross-platform markers, including tzdata on Linux for this parser.
python-dateutil requires six>=1.5. No test extras are requested.

Evidence:

- [icalendar7.3.3 metadata](https://pypi.org/pypi/icalendar/7.3.3/json)
- [python-dateutil2.9.0.post0 metadata](https://pypi.org/pypi/python-dateutil/2.9.0.post0/json)
- [six1.17.0 metadata](https://pypi.org/pypi/six/1.17.0/json)
- [Official parser documentation](https://icalendar.readthedocs.io/en/stable/)
- [Official recurrence API](https://dateutil.readthedocs.io/en/stable/rrule.html)

Planned bounds: 1MiB input, <=1000 components, reject unsupported/floating/custom
timezones unless explicitly resolved, <=366-day expansion horizon, <=2000 emitted
instances and finite iteration/work bounds. No unbounded between()/list() calls.
Moved exceptions keep original recurrence identity. Raw/provider extension fields
must not be silently discarded by future mutation round trips. Initially reject
unsupported recurrence edits and leave event notifications/invites unimplemented.
