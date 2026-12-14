# VHS tape: interactive logtest evaluation and ruleset file inspection
Output assets/demo-logtest.gif

Set Shell "bash"
Set Theme "Catppuccin Mocha"
Set FontSize 15
Set Width 1260
Set Height 780
Set Padding 20
Set WindowBar Colorful
Set BorderRadius 10
Set Margin 14
Set MarginFill "#181825"
Set TypingSpeed 30ms

Hide
Type 'export PS1="\[\e[1;36m\]❯\[\e[0m\] "'
Enter
Type "clear"
Enter
Show

Sleep 400ms
Type 'wazctl logtest run -o yaml -e "Dec 13 10:00:00 host sshd[123]: Failed password for invalid user admin from 203.0.113.10 port 22 ssh2"'
Enter
Sleep 2.8s

Type "wazctl rules files --limit 5 -o table"
Enter
Sleep 2.8s
