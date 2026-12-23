| Sistema | Descarga |
|---|---|
| Windows 10 y 11 | `pcap-hunter-windows.exe` (instalador) |
| macOS 11 o posterior, con chip de Apple (M1 o más nuevo) | `pcap-hunter-mac.dmg` |
| Ubuntu, Debian, Linux Mint... | `pcap-hunter-linux.deb` |

No están firmados (firmar cuesta dinero cada año), así que la primera vez el sistema
avisa:

- **Windows**: "Windows protegió su PC". Pulsa *Más información* y luego *Ejecutar de
  todas formas*.
- **macOS**: arrastra pcap-hunter a Aplicaciones y ábrelo. Dirá que no se puede comprobar;
  ve a *Ajustes del Sistema > Privacidad y seguridad*, baja hasta el aviso de pcap-hunter y
  pulsa *Abrir igualmente*.
- **Linux**: `sudo apt install ./pcap-hunter-linux.deb`

Cada instalador lleva un certificado firmado por GitHub de que sale de este código. Para comprobarlo, con
[GitHub CLI](https://cli.github.com) 2.49 o posterior: `gh attestation verify <archivo> -R espi0207/pcap-hunter`
