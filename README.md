# Lastro

Estou montando o Lastro em Python pra conciliar um extrato bancário com uma planilha, mesmo quando os dois não têm um ID em comum.

Já consigo ler os dois arquivos em CSV e salvar o resultado em JSON. O Lastro só confirma os vínculos exatos. Se um lançamento de R$ 100 puder bater com duas linhas diferentes da planilha, por exemplo, ele deixa o caso pra eu revisar.

Também fiz um gerador de dados fictícios com gabarito pra testar a conciliação sem usar um extrato de verdade.
