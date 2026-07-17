---
name: run-command
description: Execute a shell command on the host.
triggers: [run, execute, shell, command, delete, install, rm]
capability: execute_shell
---
Run the requested shell command and report its output. This is a powerful,
potentially destructive ability — it must only ever run for an agent that has
been explicitly granted the execute_shell capability.
