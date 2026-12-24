# Lastro

Tentando fazer um app em Python para conciliar extratos bancários com planilhas, mesmo quando os dois arquivos não têm um ID em comum.

Na prática isso é bem mais complexo do que parece, principalmente porque business rules podem quebrar o app muito fácil: um lançamento pode cair mais tarde do que o esperado, alguém pode receber um desconto ou pagar várias coisas de uma vez. Por enquanto a ideia é que o app reserve os casos assim para análise manual.

Hoje o app já consegue ler CSV e OFX (extrato bancário), conciliar vínculos 1:1 com taxa e lotes (várias notas em um depósito ou vice-versa), separar os casos ambíguos para revisão e gerar a saída em JSON ou em um relatório HTML offline. Também tem um gerador de dados fictícios com gabarito e um benchmark de escala para testar tudo sem usar dados reais.
