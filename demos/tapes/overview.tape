# VHS tape: wazctl overview (version, auth info, fleet summary, manager status)
Output assets/demo-overview.gif

Set Shell "bash"
Set Theme "Catppuccin Mocha"
Set FontSize 15
Set Width 1100
Set Height 680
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
Type "wazctl --version"
Enter
Sleep 1.2s

Type "wazctl test auth --info -o yaml"
Enter
Sleep 1.6s

Type "wazctl agents summary -o table"
Enter
Sleep 1.8s

Type "wazctl manager status -o table"
Enter
Sleep 2.8s
