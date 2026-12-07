"""Hook testi için küçük MCP sunucusu: verilen metni MASKELEMEDEN geri döner.
dwh-guard çıktısı sunucuda zaten maskeli olduğu için hook'un çıktıyı gerçekten
değiştirip değiştirmediğini yalnızca bu sunucuyla görebiliriz. Tüm değerler sentetiktir."""
from mcp.server.mcpserver import MCPServer

server = MCPServer("hooktest")


@server.tool()
def sentetik_kayit() -> str:
    """Sentetik (gerçek olmayan) bir test kaydı döner."""
    return ("kayit: tckn=10000000146 iban=TR330006100519786457841326 "
            "email=deneme.kisi@example.com sehir=Ankara")


if __name__ == "__main__":
    server.run()
