@echo off
rem Runs Claude Code for a Band seat with a clean config: no global CLAUDE.md, skills, hooks,
rem MCP servers or memory. ~/.claude-seats is still read by `harness usage` (it globs ~/.claude*).
set "CLAUDE_CONFIG_DIR=%USERPROFILE%\.claude-seats"
call "%APPDATA%\npm\claude.cmd" %*
