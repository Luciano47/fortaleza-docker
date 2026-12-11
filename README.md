# Fortaleza no Docker 🐳🏰

A Fortaleza (criptografia ponta a ponta em 5 linguagens) rodando
em containers, com a demo no navegador e o teste de cada linguagem.

## Subir tudo
```bash
docker compose up --build -d
```
Depois abra **http://localhost:8080** — a demo da Fortaleza.

## Ver os testes das 5 linguagens
```bash
docker compose logs teste-python teste-php teste-javascript teste-java teste-cpp
```
Cada um imprime `OK - todos os testes passaram`.

## Derrubar
```bash
docker compose down
```

## Serviços
| Serviço | O que faz |
|---|---|
| `demo` | nginx servindo a demo em http://localhost:8080 |
| `teste-python` | Python 3.12 roda o `--teste` |
| `teste-php` | PHP 8.3 roda o `--teste` |
| `teste-javascript` | Node 22 roda o `--teste` |
| `teste-java` | Java 21 compila e roda o `--teste` |
| `teste-cpp` | GCC 13 compila com OpenSSL e roda o `--teste` |

Projeto principal: https://github.com/Luciano47/fortaleza-criptografia
Licença MIT.
