# VHS tape: fleet & ruleset inspection with filters and table output
Output assets/demo-agents.gif

Set Shell "bash"
Set Theme "Catppuccin Mocha"
Set FontSize 15
Set Width 1260
Set Height 560
Set Padding 20
Set WindowBar Colorful
Set BorderRadius 10
Set Margin 14
Set MarginFill "#181825"
Set TypingSpeed 35ms

Hide
Type 'export PS1="\[\e[1;36m\]❯\[\e[0m\] "'
Enter
Type "clear"
Enter
Show

Sleep 400ms
Type "wazctl agents list -o table"
Enter
Sleep 2s

Type "wazctl agents list --status active --group web -o table"
Enter
Sleep 2s

Type "wazctl rules list --limit 5 -o table"
Enter
Sleep 3s
