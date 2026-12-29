# Authenticator

Autenticador de dois fatores (2FA) e gerenciador de senhas para **Android** e
**Windows**. Funciona 100% offline: não tem sincronização, conta online,
anúncios nem telemetria. No Android o app nem tem permissão de internet.

| | Android | Windows |
|---|---|---|
| Linguagem | Kotlin + Jetpack Compose | Rust + Slint |
| Visual | app de celular, abas "2FA codes" e "Passwords" | janela de desktop no estilo do KeePassXC: menus, barra lateral, tabela e painel de detalhes |
| Adicionar 2FA por QR code | câmera ou print/foto da galeria | print colado (Ctrl+V), arquivo de imagem ou "escanear tela" |
| Adicionar 2FA por texto | chave de configuração ou link `otpauth://` | chave de configuração ou link `otpauth://` |
| Importar do Google Authenticator | sim (QR de "Transferir contas") | sim (QR de "Transferir contas") |
| Senhas | lista, adicionar, ver e editar, gerador, ligar a um código 2FA | o mesmo + importar CSV do navegador + extensão que preenche no navegador |
| Preencher logins sozinho | preenchimento automático do Android, em apps e navegadores | extensão do navegador (preenche e oferece para salvar logins novos) |
| Verificação de senhas | avisa de senhas fracas ou repetidas, conferidas no próprio aparelho | igual |
| Backup automático | cópia criptografada numa pasta que você escolhe, a cada mudança | igual |
| Exportar | QR de um código só, QR no formato do Google Authenticator ou backup com senha, escolhendo o que entra | igual |
| Bloqueio | digital, rosto ou PIN/padrão/senha do celular | PIN ou senha próprio do app |
| Idioma | inglês (padrão) ou português | inglês (padrão) ou português |
| Extras | — | fica na área de notificação, inicia com o Windows, bloqueia junto com o Windows |

Os dois apps leem o mesmo arquivo de backup, então dá para passar códigos e
senhas do celular para o PC e vice-versa.

A interface vem em inglês e pode ser trocada para **português** nas
configurações (veja [Idioma](#idioma)). Os nomes de menus e botões neste README
estão em inglês, que é o padrão.

## Segurança

**Android**
- Sem permissão de internet (o próprio Android impede qualquer conexão; o CI confere isso a cada build).
- Códigos e senhas guardados criptografados (AES-256-GCM) com uma chave que fica no Android Keystore, no hardware de segurança do celular quando ele tiver. Copiar o arquivo para outro aparelho não serve de nada.
- Bloqueio por biometria (digital/rosto) com alternativa pelo PIN, padrão ou senha do celular. Também pede autenticação para exportar e para desligar o bloqueio.
- Bloqueia prints e esconde os códigos na tela de apps recentes (pode ser desligado nas configurações).
- O código ou senha copiado é marcado como sensível e apagado da área de transferência após 30 s.
- Backup do sistema Android (nuvem do Google) e transferência entre aparelhos desativados para os segredos. Use o backup criptografado do próprio app.
- Preenchimento automático: só oferece um login quando o site ou app bate com o que está salvo, e com o bloqueio do app ligado nada é preenchido sem a sua digital, rosto ou bloqueio de tela.

**Windows**
- Códigos e senhas ficam em `%APPDATA%\Authenticator\vault.dat`, protegidos em duas camadas:
  1. PIN/senha → Argon2id (64 MiB) → AES-256-GCM;
  2. por cima, a proteção de dados do Windows (DPAPI), que liga o arquivo ao seu usuário do Windows.
- Depois de 5 PINs errados o app passa a impor esperas cada vez maiores.
- Bloqueio automático por inatividade (1, 5, 15 ou 60 min, ou nunca), bloqueio manual (Ctrl+L) e quando o Windows bloqueia ou entra em suspensão.
- Mostrar o QR de um código ou exportar pede o PIN de novo.
- A janela fica invisível para prints, gravação e compartilhamento de tela (pode ser desligado).
- O que é copiado não entra no histórico da área de transferência (Win+V) nem na nuvem, e é apagado após 30 s.
- Leve: abre em uma fração de segundo e usa ~20 MB de RAM.

**Extensão do navegador**: conversa só com o app no mesmo PC (native messaging
+ pipe local do Windows), nunca pela internet. É pareada uma vez com um código
que você confirma no app, e cada mensagem é criptografada. Só entrega uma senha
com o app desbloqueado e só para o site certo (o domínio da página tem que
bater com o site salvo). "Oferecer para salvar logins" vem desligado: ao ligar,
o navegador pede a permissão de ler os sites, e o que você digita num login só
é comparado com o app neste PC. Detalhes em [docs/browser-protocol.md](docs/browser-protocol.md).

**Backup**: arquivo JSON com Argon2id + AES-256-GCM, documentado em
[docs/backup-format.md](docs/backup-format.md). Sem a senha não abre. O backup
automático grava esse mesmo tipo de arquivo numa pasta sua; quem leva a pasta
para a nuvem (se você quiser) é o seu programa de sincronização, nunca o app.

## Baixar

Cada push gera os executáveis no GitHub Actions:
**Actions → último "Build" → Artifacts**:

- `Authenticator-Windows` → `Authenticator.exe` (não precisa instalar; é só abrir)
- `Authenticator-Android` → `Authenticator.apk`

As versões prontas ficam em **Releases** (por exemplo `v2.1.0`).

- **Windows**: como o `.exe` não tem assinatura digital paga, o SmartScreen pode avisar. Clique em "Mais informações" → "Executar assim mesmo".
- **Android**: permita "instalar apps desconhecidos" para o navegador ou gerenciador de arquivos que abrir o APK. Precisa de Android 8.0 ou mais novo.

### Chave de assinatura do Android (importante)

O Android só instala uma **atualização** se ela for assinada com a mesma chave
da versão instalada. Sem uma chave sua, cada build do GitHub sai com uma chave
temporária diferente, e atualizar exigiria desinstalar o app, **perdendo as
contas**. Crie a chave uma vez, antes de começar a usar o app de verdade:

1. No PC (com o Android Studio instalado), rode `.\scripts\create-android-key.ps1`.
2. Ele cria `android\release.jks` e `android\keystore.properties`, que não vão para o git. **Guarde uma cópia do `release.jks` e da senha.**
3. Para o GitHub Actions usar a mesma chave, crie os secrets que o script mostra no final (Settings → Secrets and variables → Actions).

De qualquer forma, mantenha sempre um backup criptografado (menu → **Export / transfer**,
ou ligue o [backup automático](#backup-automático)).

## Como usar

### Trazer as contas do Google Authenticator

**Para o Android:**
1. No Google Authenticator: menu → **Transferir contas** → **Exportar contas** → escolha as contas.
2. No Authenticator: **+** → **Scan QR code** e aponte para o QR. Se forem vários QR codes, escaneie um de cada vez: o app avisa quantos faltam.

**Para o Windows:** o Google Authenticator bloqueia prints da tela de
exportação, então o caminho mais fácil é:
1. Importar no Android como acima.
2. No Android: menu (⋮) → **Export / transfer** → **Save backup file…** e envie o arquivo para o PC.
3. No Windows: **File** → **Restore backup…**.

Outra opção: tirar uma foto da tela do Google Authenticator com outro aparelho
e abrir a foto no Windows (**Tools** → **Open QR code image…**).

### Passar códigos e senhas para outro aparelho

- **Arquivo de backup** (recomendado): leva códigos e senhas, inclusive códigos que o Google Authenticator não suporta (períodos diferentes de 30 s ou 7 dígitos). Restaurar junta com o que já existe; não apaga nada.
- **QR codes** (só códigos 2FA): **Export / transfer** → **Show QR codes**. Funcionam no Google Authenticator, neste app e na maioria dos autenticadores. Quem vir esses QR codes pode copiar suas contas.
- **Um código só**: no Android, segure o dedo no código → **Show QR code**; no Windows, selecione o código → **Show QR code…**. É um QR `otpauth://` comum, que qualquer autenticador lê.
- Em **Export** dá para escolher quais códigos e senhas entram (**Choose…** no Android, caixas de seleção no Windows).

### Senhas

- **Android**: aba **Passwords** embaixo. Toque numa senha para ver/editar; o botão de copiar ao lado copia a senha; segure o dedo para copiar usuário ou código 2FA.
- **Windows**: **View** → **Passwords** (Ctrl+2). **File** → **Import passwords from browser (CSV)…** importa o CSV exportado pelo Chrome/Thorium/Edge, Firefox ou Bitwarden.
- Cada senha pode ser ligada a um código 2FA (campo "2FA code"): aí o app e a extensão mostram/preenchem o código junto.
- **Generate a password** (Android) / **Tools** → **Password generator…** (Ctrl+G, Windows) cria senhas aleatórias.
- **Password check** (Android: menu ⋮; Windows: **Tools** → **Password check…**) lista as senhas fracas, muito comuns ou usadas em mais de um login. A conferência é feita no próprio aparelho; nada é enviado. Toque/clique num item para trocar a senha.

### Preenchimento automático no Android

O app pode preencher usuário, senha e código 2FA em outros apps e nos navegadores.

1. No Authenticator: menu (⋮) → **Settings** → **Autofill** → **Turn on…** e escolha **Authenticator** na lista do Android.
2. No Chrome, abra também as configurações do Chrome → **Serviços de preenchimento automático** → **Preencher automaticamente usando outro serviço**.
3. Num campo de login, toque em **Fill in with Authenticator**. Se o bloqueio do app estiver ligado, ele pede a digital/rosto antes; se houver mais de um login para o site, você escolhe qual.

Só são sugeridos os logins cujo site bate com a página (ou com o app) aberto.

### Backup automático

Mantém uma cópia criptografada de tudo numa pasta que você escolhe, regravada
alguns segundos depois de cada mudança. É um arquivo por dia
(`authenticator-auto-backup-AAAA-MM-DD.json`) e os 7 mais novos são mantidos.

- **Android**: menu (⋮) → **Settings** → **Automatic backup** → **Set up…**: escolha a senha dos backups e a pasta.
- **Windows**: **File** → **Automatic backup…**: escolha a pasta, a senha e clique em **Turn on**.

Se a pasta for uma que o OneDrive, Google Drive, Dropbox ou Syncthing copia (ou
um pendrive/cartão), você fica protegido se perder o aparelho, e o app continua
sem usar a internet. Para restaurar, use **Restore backup** com a senha do
backup. Anote essa senha: sem ela o arquivo não abre.

### Idioma

- **Android**: menu (⋮) → **Settings** → **Language** → **Português**.
- **Windows**: **File** → **Settings…** → **Language** → **Português**.
- A extensão do navegador usa o idioma escolhido no app do Windows.

### Extensão do navegador (Windows)

Funciona no Thorium, Chrome, Edge, Brave, Vivaldi e Opera. A extensão vem dentro
do `Authenticator.exe`; não precisa baixar nada.

1. No app: **Tools** → **Browser integration…** e ligue **Allow the browser extension to connect**.
2. No navegador, abra `thorium://extensions` (ou `chrome://extensions`) e ligue o **Modo do desenvolvedor**.
3. Clique em **Carregar sem compactação** e escolha a pasta mostrada no app (botões **Copy** / **Open folder**).
4. A extensão abre as configurações dela: clique em **Connect** e depois em **Allow** no app, se os dois mostrarem o mesmo código.

Uso:
- Numa página de login, clique no ícone do Authenticator na barra do navegador e escolha o login.
- Ou aperte **Ctrl+Shift+U**: preenche usuário e senha, ou o código 2FA na página seguinte.
- Se o app estiver bloqueado (ou fechado na área de notificação), a janela aparece pedindo o PIN e o preenchimento continua depois.
- Para salvar um login novo: digite na página, clique no ícone → **Save login from this page**.
- Para a extensão **oferecer sozinha** para salvar: nas configurações da extensão, ligue **Offer to save logins** (o navegador pede a permissão de ler os sites). Depois de entrar num site com um login que ainda não está no app, aparece um cartão no canto de baixo da página com **Save** / **Not now** / **Never for this site**. Com o app bloqueado nada é perguntado. Vale desligar a oferta de salvar senhas do próprio navegador, para os dois não perguntarem ao mesmo tempo.
- Em **Settings** dá para fazer o app perguntar antes de entregar cada senha ao navegador.

### Passkeys (Windows)

O app cria e guarda passkeys (chaves de acesso) e entra nos sites com elas,
no lugar do Windows Hello.

1. Nas configurações da extensão, ligue **Use passkeys from Authenticator**.
2. No site, vá nas configurações de segurança e adicione uma passkey: a janela do Authenticator abre, mostra o site e a conta e pede o PIN.
3. Para entrar, escolha a opção de passkey do site e confirme na janela do Authenticator.

- **Tools** → **Passkeys…** lista e exclui as passkeys. Elas entram no backup (manual e automático).
- Enquanto a opção está ligada, o navegador não usa as passkeys do celular, do Windows Hello ou de chave USB. Para usar uma dessas, clique em **Other passkey** na janela do Authenticator e comece de novo no site em até 1 minuto. Nesse minuto os sites podem dizer que este PC não aceita passkeys; clicar no ícone da extensão encerra a pausa na hora.
- O app do Android ainda não usa passkeys e as ignora ao restaurar um backup. Guarde os backups feitos no Windows.
- **Vindo do KOS Keys?** Na extensão KOS Keys, clique em salvar backup. No app, use **File** → **Restore backup…**, escolha esse arquivo (`kos-keys-AAAA-MM-DD.json`) e digite a senha mestra do KOS Keys. As passkeys continuam valendo nos sites. Depois desligue ou remova o KOS Keys: os dois não podem receber os pedidos do navegador ao mesmo tempo.
- Só funciona no navegador, não em outros programas.
- Tenha sempre outra forma de entrar na conta (senha, códigos de recuperação).

### Windows: área de notificação e iniciar com o Windows

- Fechar a janela (X) deixa o app rodando na área de notificação, perto do relógio (dá para desligar em **Settings**). Clique no ícone para abrir; clique com o botão direito para bloquear ou sair.
- **Settings** → **Start with Windows**: o app já começa bloqueado e escondido na área de notificação, pronto para a extensão.
- Abrir o `Authenticator.exe` de novo só mostra a janela que já está rodando.

### Windows: atalhos

| Tecla | Ação |
|---|---|
| Ctrl+1 / Ctrl+2 | códigos 2FA / senhas |
| Ctrl+N / Ctrl+Shift+N | adicionar código / senha |
| Enter ou duplo clique | copiar código ou senha |
| Ctrl+B / Ctrl+T | copiar usuário / código 2FA da senha |
| Ctrl+U | abrir o site |
| Ctrl+E / Del | editar / excluir |
| Ctrl+F | buscar |
| Ctrl+V | colar print de QR code |
| Ctrl+G | gerador de senhas |
| Ctrl+L | bloquear |
| Ctrl+W / Ctrl+Q | esconder na área de notificação / sair |

Para pegar um QR que está na tela: **Win+Shift+S**, selecione o QR, volte ao app e aperte **Ctrl+V**. Ou use **Tools** → **Scan screen for a QR code**.

**Esqueci o PIN do Windows**: não há como recuperar (é o que protege as contas).
Na tela de bloqueio, "Forgot your PIN?" apaga os dados do PC; depois restaure
de um backup.

## Compilar no seu PC

Os scripts ficam na raiz e em `scripts\`. Dá para dar dois cliques nos `.cmd`
ou rodar no terminal com opções.

### App do Windows

Requisitos (uma vez):
```powershell
winget install Rustlang.Rustup
winget install Microsoft.VisualStudio.2022.BuildTools --override "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```

Compilar:
```powershell
.\build-windows.cmd            # gera dist\Authenticator.exe
.\build-windows.cmd -Test -Run # roda os testes, compila e abre
.\build-windows.cmd -Dev       # compilação rápida para testar mudanças
```

### App do Android

Requisito: [Android Studio](https://developer.android.com/studio) (abra uma vez
para ele baixar o SDK).

```powershell
.\build-android.cmd            # gera dist\Authenticator-debug.apk
.\build-android.cmd -Install   # compila e instala no celular conectado por USB (depuração USB ligada)
.\build-android.cmd -Release   # gera dist\Authenticator.apk assinado com a sua chave
```

A versão de teste (debug) se instala **ao lado** da versão normal, com o nome
"Authenticator (debug)", então testes nunca mexem nas suas contas reais.
Também dá para abrir a pasta `android\` direto no Android Studio.

### Testes

```powershell
cd windows; cargo test                 # Rust: RFC 4226/6238, importação, backup, cofre, QR, extensão, traduções
cd android; .\gradlew.bat -p core test # Kotlin: mesma lógica e mesmos vetores
python android\check-translations.py   # confere se todo texto do Android tem tradução
```

Os dois conjuntos de testes usam os mesmos vetores em `docs/test-vectors/`,
incluindo um backup gerado por cada app, para garantir que um sempre abre o
backup do outro.

## Estrutura

```
windows/            App do Windows (Rust)
  src/              núcleo (otp, migration, backup, crypto, vault, login, csv, merge, health, autobackup, i18n)
  src/gui/          interface, área de notificação, integração com o navegador
  src/browser/      protocolo da extensão, pipe local e host de native messaging
  ui/app.slint      telas
  lang/pt/          textos em português (arquivo .po)
browser-extension/  extensão para navegadores Chromium (Manifest V3)
android/
  core/             lógica em Kotlin puro (testada no PC, sem Android)
  app/              app Android (Compose, CameraX, Keystore, biometria, preenchimento automático)
docs/               formato do backup, protocolo da extensão e vetores de teste
scripts/            scripts de compilação para o Windows
.github/workflows/  CI: compila e testa os dois apps
```

## Créditos

Interface do Windows feita com [Slint](https://slint.dev). Ícones Material Design
(Apache 2.0). Leitura de QR no Android com ZXing (Apache 2.0) e no Windows com
rqrr. Argon2 no Android pelo Bouncy Castle; criptografia no Windows pelos crates
RustCrypto.
