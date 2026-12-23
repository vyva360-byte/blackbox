# BLACKBOX rescue demo — VHS recording tape.
#
# Render from the repository root:
#   vhs docs/demo.tape
# Produces docs/demo.gif (1440x900 @ 2x-style crisp terminal capture, dark theme).
# Requires: vhs, ttyd, ffmpeg, pwsh 7, node 18+, and a built bbox binary
# (cargo build --release -p bbox-cli). The demo runs entirely inside a temp directory.

Output docs/demo.gif

Set Shell "pwsh"
Set FontFamily "JetBrains Mono"
Set FontSize 18
Set Width 1440
Set Height 900
Set Padding 28
Set Margin 0
Set MarginFill "#010207"
Set Theme "Catppuccin Mocha"
Set TypingSpeed 55ms
Set LoopOffset 0

Hide
Type "Clear-Host"
Enter
Sleep 500ms
Show

Type "# BLACKBOX — a rogue agent leaks a Stripe key, loops, and tries to nuke ./sandbox-prod"
Enter
Sleep 1200ms

Type "pwsh -NoLogo -NoProfile -File ./examples/demo-rogue-agent/run-demo.ps1"
Enter
Sleep 34s
