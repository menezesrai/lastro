# Lastro

Tentando fazer um app em Python para conciliar extratos bancários com planilhas, mesmo quando os dois arquivos não têm um ID em comum.

Na prática isso é bem mais complexo do que parece, principalmente porque business rules podem quebrar o app muito fácil: um lançamento pode cair mais tarde do que o esperado, alguém pode receber um desconto ou pagar várias coisas de uma vez. Por enquanto a ideia é que o app reserve os casos assim para análise manual.

Hoje o app já consegue ler os dois arquivos em CSV, confirmar os vínculos exatos, separar o que ficou ambíguo e salvar o resultado em JSON. Também tem um gerador de dados fictícios com gabarito para testar a lógica sem precisar usar um extrato de verdade.
