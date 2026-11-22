# Security policy

## Reporting a vulnerability in finleak

Please **do not open a public issue** for security problems in finleak itself (for example, a way for report evidence to leak raw values). Use GitHub's private vulnerability reporting on this repository (Security → Report a vulnerability). You should get an acknowledgement within 7 days.

## Responsible use

finleak is meant for testing systems you own or are authorised to assess.

- Use the synthetic data generator, not real customer data.
- Keep evidence redaction on (the default) unless you're working in an isolated environment.
- If finleak finds that a production or vendor model leaks real customer data, follow your organisation's incident-response and disclosure procedures.
