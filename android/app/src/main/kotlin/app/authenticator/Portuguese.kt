package app.authenticator

/**
 * Portuguese (Brazil) texts, keyed by the English text used in the code.
 * `python3 android/check-translations.py` (run by the build) fails when a text
 * of the app has no entry here.
 */
object Portuguese {
    val table: Map<String, String> = mapOf(
        "\"%s\" will be removed from this phone. Its 2FA code (if any) is kept." to
            "\"%s\" será removida deste celular. O código 2FA dela (se houver) é mantido.",
        "\"%s\" will be removed from this phone. Make sure you can still sign in another way (for example, the account is also on another device), or you may lose access." to
            "\"%s\" será removida deste celular. Confirme que você ainda consegue entrar de outro jeito (por exemplo, a conta também está em outro aparelho), ou você pode perder o acesso.",
        "%d of %d passwords need attention" to
            "%d de %d senhas precisam de atenção",
        "%d passwords checked on this phone." to
            "%d senhas verificadas neste celular.",
        "%s 2FA codes" to
            "%s códigos 2FA",
        "%s accounts left out (not supported by Google Authenticator): use a backup file for those." to
            "%s contas ficaram de fora (o Google Authenticator não aceita): use um arquivo de backup para elas.",
        "%s entries could not be read." to
            "%s itens não puderam ser lidos.",
        "%s in %s." to
            "%s em %s.",
        "%s of %s 2FA codes" to
            "%s de %s códigos 2FA",
        "%s passwords updated." to
            "%s senhas atualizadas.",
        "%s QR codes" to
            "%s códigos QR",
        "%s rows skipped." to
            "%s linhas ignoradas.",
        "%s were already here." to
            "%s já estavam aqui.",
        "%s were already in the list." to
            "%s já estavam na lista.",
        ", %s of %s passwords" to
            ", %s de %s senhas",
        ", all %s passwords" to
            ", todas as %s senhas",
        "1 2FA code" to
            "1 código 2FA",
        "1 account left out (not supported by Google Authenticator): use a backup file for it." to
            "1 conta ficou de fora (o Google Authenticator não aceita): use um arquivo de backup para ela.",
        "1 entry could not be read." to
            "1 item não pôde ser lido.",
        "1 password updated." to
            "1 senha atualizada.",
        "1 QR code" to
            "1 código QR",
        "1 row skipped." to
            "1 linha ignorada.",
        "1 was already here." to
            "1 já estava aqui.",
        "1 was already in the list." to
            "1 já estava na lista.",
        "2FA code" to
            "Código 2FA",
        "2FA code copied." to
            "Código 2FA copiado.",
        "2FA code for this login" to
            "Código 2FA deste login",
        "2FA codes" to
            "Códigos 2FA",
        "2FA codes (%s of %s)" to
            "Códigos 2FA (%s de %s)",
        "About" to
            "Sobre",
        "Account" to
            "Conta",
        "account" to
            "conta",
        "Account (e.g. you@example.com)" to
            "Conta (ex.: voce@exemplo.com)",
        "Account deleted." to
            "Conta excluída.",
        "accounts" to
            "contas",
        "Add account" to
            "Adicionar conta",
        "Add from link" to
            "Adicionar do link",
        "Add password" to
            "Adicionar senha",
        "Added %s accounts." to
            "%s contas adicionadas.",
        "Added %s and %s." to
            "Adicionados: %s e %s.",
        "Added %s passwords." to
            "%s senhas adicionadas.",
        "Added 1 account." to
            "1 conta adicionada.",
        "Added 1 password." to
            "1 senha adicionada.",
        "Advanced options" to
            "Opções avançadas",
        "After 1 minute" to
            "Após 1 minuto",
        "After 30 seconds" to
            "Após 30 segundos",
        "After 5 minutes" to
            "Após 5 minutos",
        "Algorithm" to
            "Algoritmo",
        "All" to
            "Todos",
        "All %s 2FA codes" to
            "Todos os %s códigos 2FA",
        "All %s accounts are already in the list." to
            "As %s contas já estão na lista.",
        "All %s QR codes imported." to
            "Todos os %s códigos QR foram importados.",
        "All passwords" to
            "Todas as senhas",
        "Also hides the codes in the recent apps screen" to
            "Também esconde os códigos na tela de apps recentes",
        "Another password" to
            "Outra senha",
        "Anyone who sees these codes can copy your accounts. Show them only to your own device." to
            "Quem vir estes códigos pode copiar suas contas. Mostre só para o seu próprio aparelho.",
        "App lock" to
            "Bloqueio do app",
        "Authenticator is locked" to
            "O Authenticator está bloqueado",
        "Autofill" to
            "Preenchimento automático",
        "Automatic backup" to
            "Backup automático",
        "Automatic backup failed: %s" to
            "O backup automático falhou: %s",
        "Avoid look-alikes (I l 1 O 0)" to
            "Evitar caracteres parecidos (I l 1 O 0)",
        "Back" to
            "Voltar",
        "Back up now" to
            "Fazer backup agora",
        "Backup of %s and %s saved." to
            "Backup de %s e %s salvo.",
        "Backup of %s saved." to
            "Backup de %s salvo.",
        "Backup password" to
            "Senha do backup",
        "Block screenshots" to
            "Bloquear capturas de tela",
        "Camera access is needed to scan QR codes. You can also scan a screenshot instead." to
            "O acesso à câmera é necessário para ler códigos QR. Você também pode ler uma captura de tela.",
        "Cancel" to
            "Cancelar",
        "Capital letters (A-Z)" to
            "Letras maiúsculas (A-Z)",
        "Changed %s · added %s" to
            "Alterada em %s · adicionada em %s",
        "Change…" to
            "Alterar…",
        "Checked on this phone; nothing is sent anywhere. Tap a login to change its password." to
            "Verificado neste celular; nada é enviado para lugar nenhum. Toque em um login para trocar a senha dele.",
        "Choose a folder that your cloud or sync app copies, or a memory card, and you are covered if the phone is lost. The app itself still never uses the internet." to
            "Escolha uma pasta que o seu app de nuvem ou de sincronização copie, ou um cartão de memória, e você fica protegido se perder o celular. O app em si continua sem nunca usar a internet.",
        "Choose a password for the backup files. You need it to restore them, so write it down somewhere safe." to
            "Escolha uma senha para os arquivos de backup. Você precisa dela para restaurá-los; anote em um lugar seguro.",
        "Choose a saved login" to
            "Escolha um login salvo",
        "Choose at least one 2FA code to export." to
            "Escolha pelo menos um código 2FA para exportar.",
        "Choose folder…" to
            "Escolher pasta…",
        "Choose what to export" to
            "Escolha o que exportar",
        "Choose…" to
            "Escolher…",
        "Clear copied codes and passwords" to
            "Limpar códigos e senhas copiados",
        "Close" to
            "Fechar",
        "Close search" to
            "Fechar busca",
        "Code %s of %s" to
            "Código %s de %s",
        "Code copied." to
            "Código copiado.",
        "Contains the user name or the name of the site" to
            "Contém o nome de usuário ou o nome do site",
        "Copy 2FA code" to
            "Copiar código 2FA",
        "Copy password" to
            "Copiar senha",
        "Copy user name" to
            "Copiar usuário",
        "Could not create the backup file." to
            "Não foi possível criar o arquivo de backup.",
        "Could not open the file for writing." to
            "Não foi possível abrir o arquivo para gravar.",
        "Could not open the file." to
            "Não foi possível abrir o arquivo.",
        "Could not open the image" to
            "Não foi possível abrir a imagem",
        "Could not open your passwords. Open Authenticator to check." to
            "Não foi possível abrir suas senhas. Abra o Authenticator para verificar.",
        "Could not read the file." to
            "Não foi possível ler o arquivo.",
        "Could not read the image: %s" to
            "Não foi possível ler a imagem: %s",
        "Could not restore the backup." to
            "Não foi possível restaurar o backup.",
        "Could not save the backup: %s" to
            "Não foi possível salvar o backup: %s",
        "Could not save: %s" to
            "Não foi possível salvar: %s",
        "Could not write the backup file." to
            "Não foi possível gravar o arquivo de backup.",
        "Counter" to
            "Contador",
        "Counter (HOTP)" to
            "Contador (HOTP)",
        "Create backup" to
            "Criar backup",
        "Decrypting backup…" to
            "Descriptografando o backup…",
        "Delete" to
            "Excluir",
        "Delete account?" to
            "Excluir a conta?",
        "Delete account…" to
            "Excluir conta…",
        "Delete password?" to
            "Excluir a senha?",
        "Delete password…" to
            "Excluir senha…",
        "Delete stored data and start over" to
            "Apagar os dados guardados e começar de novo",
        "Delete stored data?" to
            "Apagar os dados guardados?",
        "Digits" to
            "Dígitos",
        "Digits (0-9)" to
            "Números (0-9)",
        "Discard" to
            "Descartar",
        "Discard changes?" to
            "Descartar as alterações?",
        "Done" to
            "Concluído",
        "Edit account" to
            "Editar conta",
        "Edit or delete" to
            "Editar ou excluir",
        "Encrypted backup file" to
            "Arquivo de backup criptografado",
        "Encrypted backup from this app on Android or Windows" to
            "Backup criptografado deste app no Android ou no Windows",
        "Encrypting backup…" to
            "Criptografando o backup…",
        "Enter setup key" to
            "Digitar chave de configuração",
        "Enter the password used when the backup was created." to
            "Digite a senha usada quando o backup foi criado.",
        "Enter the service or account name." to
            "Digite o nome do serviço ou da conta.",
        "Export / transfer" to
            "Exportar / transferir",
        "Export QR code %s" to
            "Código QR de exportação %s",
        "Fill in the 2FA code" to
            "Preencher o código 2FA",
        "Fill in with Authenticator" to
            "Preencher com o Authenticator",
        "Fills in your saved user names, passwords and 2FA codes in other apps and in the browser." to
            "Preenche seus usuários, senhas e códigos 2FA salvos em outros apps e no navegador.",
        "Fingerprint, face or screen lock (PIN, pattern, password)" to
            "Digital, rosto ou bloqueio de tela (PIN, padrão, senha)",
        "Folder: %s" to
            "Pasta: %s",
        "For %s, in the app %s" to
            "Para %s, no app %s",
        "For example: GitHub" to
            "Por exemplo: GitHub",
        "For the app %s" to
            "Para o app %s",
        "From a website, or Google Authenticator's export screen" to
            "De um site, ou da tela de exportação do Google Authenticator",
        "From Google Authenticator: open it → menu → Transfer accounts → Export accounts, then use \"Scan QR code\" here for each code it shows." to
            "Do Google Authenticator: abra-o → menu → Transferir contas → Exportar contas, e use \"Ler código QR\" aqui para cada código que ele mostrar.",
        "Generate a password" to
            "Gerar uma senha",
        "Google Authenticator code %s of %s done. Scan the next one." to
            "Código %s de %s do Google Authenticator concluído. Leia o próximo.",
        "Google Authenticator only supports 30-second codes with 6 or 8 digits. Use an encrypted backup file instead." to
            "O Google Authenticator só aceita códigos de 30 segundos com 6 ou 8 dígitos. Use um arquivo de backup criptografado.",
        "Hide password" to
            "Ocultar senha",
        "Immediately" to
            "Imediatamente",
        "In Chrome, also open Chrome's Settings, Autofill services, and choose \"Autofill using another service\"." to
            "No Chrome, abra também as Configurações do Chrome, Serviços de preenchimento automático, e escolha \"Preencher automaticamente usando outro serviço\".",
        "In Google Authenticator: Transfer accounts → Import accounts. In this app: + → Scan QR code." to
            "No Google Authenticator: Transferir contas → Importar contas. Neste app: + → Ler código QR.",
        "Keep editing" to
            "Continuar editando",
        "Keeps an encrypted copy of your 2FA codes and passwords in a folder you choose, updated whenever something changes." to
            "Mantém uma cópia criptografada dos seus códigos 2FA e senhas em uma pasta que você escolhe, atualizada sempre que algo muda.",
        "Language" to
            "Idioma",
        "Last backup failed (%s): %s" to
            "O último backup falhou (%s): %s",
        "Last backup: %s" to
            "Último backup: %s",
        "Length: %s" to
            "Tamanho: %s",
        "Lock" to
            "Bloquear",
        "Lock after leaving the app" to
            "Bloquear depois de sair do app",
        "Looking for a QR code…" to
            "Procurando um código QR…",
        "More" to
            "Mais",
        "Move down" to
            "Mover para baixo",
        "Move up" to
            "Mover para cima",
        "New password" to
            "Nova senha",
        "Next" to
            "Próximo",
        "Next code" to
            "Próximo código",
        "No accounts match your search." to
            "Nenhuma conta corresponde à busca.",
        "No accounts yet" to
            "Nenhuma conta ainda",
        "No backup written yet." to
            "Nenhum backup gravado ainda.",
        "No passwords match your search." to
            "Nenhuma senha corresponde à busca.",
        "No passwords saved yet." to
            "Nenhuma senha salva ainda.",
        "No passwords yet" to
            "Nenhuma senha ainda",
        "No QR code found in this image. Make sure the whole code is visible." to
            "Nenhum código QR encontrado nesta imagem. Confira se o código aparece inteiro.",
        "No saved login has a 2FA code linked." to
            "Nenhum login salvo tem um código 2FA ligado.",
        "No weak or reused passwords found." to
            "Nenhuma senha fraca ou repetida.",
        "None" to
            "Nenhum",
        "None · tap to link one of your codes" to
            "Nenhum · toque para ligar um dos seus códigos",
        "Not an authenticator QR code" to
            "Não é um código QR de autenticador",
        "Notes" to
            "Notas",
        "Nothing is filled in without your fingerprint, face or screen lock while the app lock is on." to
            "Nada é preenchido sem a sua digital, rosto ou bloqueio de tela enquanto o bloqueio do app está ligado.",
        "Nothing to add." to
            "Nada para adicionar.",
        "Nothing to back up yet." to
            "Nada para fazer backup ainda.",
        "Nothing to import." to
            "Nada para importar.",
        "On. Tap a user name or password field in another app or in the browser and choose Authenticator." to
            "Ligado. Toque em um campo de usuário ou senha em outro app ou no navegador e escolha Authenticator.",
        "One file per day; the newest %d are kept. To restore, use \"Restore backup file\" with the backup password." to
            "Um arquivo por dia; os %d mais novos são mantidos. Para restaurar, use \"Restaurar arquivo de backup\" com a senha do backup.",
        "Only one kind of character: make it longer or mix letters, digits and symbols" to
            "Só um tipo de caractere: aumente a senha ou misture letras, números e símbolos",
        "Open / edit" to
            "Abrir / editar",
        "Open the phone's settings, search for \"Autofill service\" and choose Authenticator." to
            "Abra as configurações do celular, procure por \"Serviço de preenchimento automático\" e escolha Authenticator.",
        "Open website" to
            "Abrir site",
        "Or paste a link" to
            "Ou cole um link",
        "Other passwords" to
            "Outras senhas",
        "otpauth://… or otpauth-migration://…" to
            "otpauth://… ou otpauth-migration://…",
        "Password" to
            "Senha",
        "password" to
            "senha",
        "Password (at least %d characters)" to
            "Senha (pelo menos %d caracteres)",
        "Password (at least %s characters)" to
            "Senha (pelo menos %s caracteres)",
        "Password check" to
            "Verificação de senhas",
        "Password copied." to
            "Senha copiada.",
        "Password deleted." to
            "Senha excluída.",
        "Password saved." to
            "Senha salva.",
        "Passwords" to
            "Senhas",
        "passwords" to
            "senhas",
        "Passwords (%s of %s) · backup file only" to
            "Senhas (%s de %s) · só no arquivo de backup",
        "Period (seconds)" to
            "Período (segundos)",
        "Point the camera at the QR code. Google Authenticator exports with several codes are imported one by one." to
            "Aponte a câmera para o código QR. Exportações do Google Authenticator com vários códigos são importadas uma a uma.",
        "Previous" to
            "Anterior",
        "QR codes (Google Authenticator format)" to
            "Códigos QR (formato do Google Authenticator)",
        "Removes them from the clipboard after 30 seconds" to
            "Tira da área de transferência depois de 30 segundos",
        "Repeat password" to
            "Repita a senha",
        "Restore" to
            "Restaurar",
        "Restore backup file" to
            "Restaurar arquivo de backup",
        "Save" to
            "Salvar",
        "Save backup file…" to
            "Salvar arquivo de backup…",
        "Save the logins of your websites here, or bring them from the Windows app with a backup file (menu → Restore backup file)." to
            "Guarde aqui os logins dos seus sites, ou traga-os do app do Windows com um arquivo de backup (menu → Restaurar arquivo de backup).",
        "Saves the chosen 2FA codes and passwords in a password-protected file (Argon2id + AES-256). Restore it with this app on Windows or on another phone. Without the password the file cannot be opened." to
            "Salva os códigos 2FA e senhas escolhidos em um arquivo protegido por senha (Argon2id + AES-256). Restaure com este app no Windows ou em outro celular. Sem a senha o arquivo não pode ser aberto.",
        "Scan a QR code, enter a setup key, or import everything from Google Authenticator." to
            "Leia um código QR, digite uma chave de configuração ou importe tudo do Google Authenticator.",
        "Scan it with any authenticator app. In Google Authenticator: + → Scan a QR code. In this app: + → Scan QR code." to
            "Leia com qualquer app autenticador. No Google Authenticator: + → Ler código QR. Neste app: + → Ler código QR.",
        "Scan QR code" to
            "Ler código QR",
        "Scan QR from image" to
            "Ler QR de uma imagem",
        "Scan them with Google Authenticator, this app on another phone, or most other authenticator apps. Only 2FA codes: passwords go only in the backup file." to
            "Leia com o Google Authenticator, com este app em outro celular ou com a maioria dos apps autenticadores. Só códigos 2FA: as senhas vão apenas no arquivo de backup.",
        "Scan with your other device" to
            "Leia com o seu outro aparelho",
        "Screenshot or photo saved on the phone" to
            "Captura de tela ou foto salva no celular",
        "Search" to
            "Buscar",
        "Search codes" to
            "Buscar códigos",
        "Search passwords" to
            "Buscar senhas",
        "Secret key" to
            "Chave secreta",
        "Security" to
            "Segurança",
        "Service" to
            "Serviço",
        "Service (e.g. GitHub)" to
            "Serviço (ex.: GitHub)",
        "Set up a screen lock on your phone to use this" to
            "Configure um bloqueio de tela no celular para usar isto",
        "Set up…" to
            "Configurar…",
        "Settings" to
            "Configurações",
        "Shorter than %d characters" to
            "Menos de %d caracteres",
        "Show backup password" to
            "Mostrar a senha do backup",
        "Show export codes" to
            "Mostrar códigos de exportação",
        "Show password" to
            "Mostrar senha",
        "Show QR code" to
            "Mostrar código QR",
        "Show QR code (export this account)" to
            "Mostrar código QR (exportar esta conta)",
        "Show QR codes" to
            "Mostrar códigos QR",
        "Skipped %s" to
            "Ignorado: %s",
        "Small letters (a-z)" to
            "Letras minúsculas (a-z)",
        "Suggested" to
            "Sugeridos",
        "Symbols (!@#…)" to
            "Símbolos (!@#…)",
        "Tap a code to copy it · long-press to edit" to
            "Toque em um código para copiar · segure para editar",
        "Tap to open · copy button copies the password" to
            "Toque para abrir · o botão de copiar copia a senha",
        "The backup folder cannot be opened. Choose it again in Settings." to
            "A pasta de backup não pôde ser aberta. Escolha de novo nas Configurações.",
        "The backup is empty." to
            "O backup está vazio.",
        "The camera could not be started: %s" to
            "Não foi possível iniciar a câmera: %s",
        "The changes you made to this password are not saved." to
            "As alterações que você fez nesta senha não foram salvas.",
        "The counter must be a number." to
            "O contador precisa ser um número.",
        "The encryption key for the stored data is missing (were the app's files restored from another phone?)." to
            "A chave de criptografia dos dados guardados sumiu (os arquivos do app foram restaurados de outro celular?).",
        "The passwords do not match." to
            "As senhas não são iguais.",
        "The period must be a number of seconds." to
            "O período precisa ser um número de segundos.",
        "The stored data could not be decrypted (%s)." to
            "Não foi possível descriptografar os dados guardados (%s).",
        "The stored data has an unknown format." to
            "Os dados guardados têm um formato desconhecido.",
        "This account is already in the list." to
            "Esta conta já está na lista.",
        "This app has no internet permission: your codes and passwords never leave the phone unless you export them. They are stored encrypted with a key kept in the Android Keystore." to
            "Este app não tem permissão de internet: seus códigos e senhas nunca saem do celular, a não ser que você exporte. Eles ficam guardados criptografados com uma chave mantida no Android Keystore.",
        "This file is too large to be a backup." to
            "Este arquivo é grande demais para ser um backup.",
        "This folder cannot be used. Choose another one." to
            "Esta pasta não pode ser usada. Escolha outra.",
        "This login has nothing to fill in here." to
            "Este login não tem nada para preencher aqui.",
        "This permanently deletes the unreadable data. You can then restore your accounts from a backup file or re-add them." to
            "Isto apaga de vez os dados que não podem ser lidos. Depois você pode restaurar suas contas de um arquivo de backup ou adicioná-las de novo.",
        "This phone has no folder chooser." to
            "Este celular não tem seletor de pastas.",
        "Time-based (TOTP)" to
            "Por tempo (TOTP)",
        "Title" to
            "Título",
        "To export a single 2FA code, long-press it in the list and choose \"Show QR code\"." to
            "Para exportar um único código 2FA, segure-o na lista e escolha \"Mostrar código QR\".",
        "Turn off" to
            "Desligar",
        "Turn off app lock" to
            "Desligar o bloqueio do app",
        "Turn on…" to
            "Ligar…",
        "Type" to
            "Tipo",
        "Type the secret key or paste an otpauth:// link" to
            "Digite a chave secreta ou cole um link otpauth://",
        "Unlock" to
            "Desbloquear",
        "Unlock Authenticator" to
            "Desbloquear o Authenticator",
        "Unlock the app first." to
            "Desbloqueie o app primeiro.",
        "Use a screenshot instead" to
            "Usar uma captura de tela",
        "Use at least %d characters." to
            "Use pelo menos %d caracteres.",
        "Use at least %s characters." to
            "Use pelo menos %s caracteres.",
        "Use this password" to
            "Usar esta senha",
        "Use your fingerprint, face or screen lock" to
            "Use sua digital, rosto ou bloqueio de tela",
        "Use your fingerprint, face or screen lock to continue." to
            "Use sua digital, rosto ou bloqueio de tela para continuar.",
        "Used for more than one login" to
            "Usada em mais de um login",
        "User name copied." to
            "Usuário copiado.",
        "User name or email" to
            "Usuário ou e-mail",
        "uses settings some apps (like Google Authenticator) may not support" to
            "usa configurações que alguns apps (como o Google Authenticator) podem não aceitar",
        "Very common or easy to guess" to
            "Muito comum ou fácil de adivinhar",
        "Website" to
            "Site",
        "What to export" to
            "O que exportar",
        "Which 2FA code?" to
            "Qual código 2FA?",
        "Which login?" to
            "Qual login?",
        "Wrong password for this backup." to
            "Senha errada para este backup.",
        "Your accounts could not be opened" to
            "Não foi possível abrir suas contas",

        // Messages made by the core library (see tCore).
        "Secret is empty" to
            "A chave está vazia",
        "Invalid secret: characters after '=' padding" to
            "Chave inválida: há caracteres depois do '=' final",
        "Unsupported algorithm" to
            "Algoritmo não suportado",
        "Not an otpauth:// link" to
            "Não é um link otpauth://",
        "Malformed otpauth link" to
            "Link otpauth malformado",
        "Invalid digits value" to
            "Valor de dígitos inválido",
        "Invalid period value" to
            "Valor de período inválido",
        "Invalid counter value" to
            "Valor de contador inválido",
        "Invalid counter" to
            "Contador inválido",
        "The link has no secret" to
            "O link não tem chave secreta",
        "HOTP link has no counter" to
            "O link HOTP não tem contador",
        "This QR code is not an authenticator code" to
            "Este código QR não é um código de autenticador",
        "Not a Google Authenticator export code" to
            "Não é um código de exportação do Google Authenticator",
        "The export code has no data" to
            "O código de exportação não tem dados",
        "The export code data is not valid base64" to
            "Os dados do código de exportação não são base64 válido",
        "Export code is truncated" to
            "O código de exportação está incompleto",
        "Export code is corrupt" to
            "O código de exportação está corrompido",
        "Name or issuer is too long" to
            "O nome ou o serviço é longo demais",
        "A login needs a title or a website" to
            "Um login precisa de um título ou de um site",
        "A field is too long" to
            "Um campo é longo demais",
        "This is not an Authenticator backup file" to
            "Este não é um arquivo de backup do Authenticator",
        "Unsupported encryption. Update the app." to
            "Criptografia não suportada. Atualize o app.",
        "Unsupported key derivation parameters" to
            "Parâmetros de derivação de chave não suportados",
        "Unsupported backup contents" to
            "Conteúdo de backup não suportado",
        "Wrong password" to
            "Senha errada",
    )

    /** Core messages with a value inside: the groups of the pattern replace the `%s` in order. */
    val patterns: List<Pair<Regex, String>> = listOf(
        Regex("Invalid character '(.*)' in secret \\(allowed: A-Z, 2-7\\)") to "Caractere '%s' inválido na chave (permitidos: A-Z, 2-7)",
        Regex("Unsupported OTP type '(.*)'") to "Tipo de OTP '%s' não suportado",
        Regex("Unsupported algorithm '(.*)'") to "Algoritmo '%s' não suportado",
        Regex("Unsupported number of digits: (.*)") to "Quantidade de dígitos não suportada: %s",
        Regex("Unsupported period: (.*)") to "Período não suportado: %s",
        Regex("Unsupported backup version (.*)\\. Update the app\\.") to "Versão de backup %s não suportada. Atualize o app.",
        Regex("The file is damaged: (.*)") to "O arquivo está danificado: %s",
        Regex("(.*): unsupported algorithm \\(MD5\\)") to "%s: algoritmo não suportado (MD5)",
        Regex("(.*): unsupported digit count") to "%s: quantidade de dígitos não suportada",
    )
}
