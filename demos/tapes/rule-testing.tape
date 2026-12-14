# VHS tape: end-to-end v2 rule testing (scaffold -> validate -> run --deploy -> JUnit)
Output assets/demo-rule-testing.gif

Set Shell "bash"
Set Theme "Catppuccin Mocha"
Set FontSize 15
Set Width 1220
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
Type "wazctl init rule ssh_bruteforce --template correlation --dir tests/"
Enter
Sleep 1.4s

Type "wazctl test validate tests/ -o table"
Enter
Sleep 1.8s

Type "wazctl test rule tests/ --deploy -o table --junit tests/junit.xml"
Enter
Sleep 2.4s

Type "head -n 10 tests/junit.xml"
Enter
Sleep 3s
