# Development

Keep changes incremental and explain consequential choices in docs/design.md.

Use the Go standard library unless a concrete requirement justifies a dependency. Keep forwarding destinations host-configured and authenticate invitations before opening them. Keep application secrets inside the end-to-end connection.

Do not add source comments or docstrings. Use clear names and small functions. Go comments are mechanically rejected by the test suite.

Verify changed behavior through the actual public interface. Add a failing regression check for a reproduced bug, then rerun it after the fix. Keep tests about observable behavior.

Run make verify before publishing changes. It must exercise the compiled CLI as separate processes. Report network conditions that were not tested. Do not claim that loopback verification establishes NAT traversal or public-internet behavior.

The verification approach follows the user-selected Lauren Poteto Rules at https://github.com/unicodef1wn/lauren-poteto-rules/blob/main/SKILL.md. Keep enforceable constraints in code and CI, and keep the working path simple.
