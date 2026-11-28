# K3s Cluster Telegram Admin Bot

Bot Telegram leggero (solo libreria standard Python) per gestire e monitorare il cluster Kubernetes (K3s) dell'HomeLab da remoto.

## Caratteristiche Principali

- 📊 **Stato Pod in tempo reale**: Visualizzazione con icone intuitive (`🟢 Running`, `🟡 Pending`, `🔴 CrashLoopBackOff`).
- ⚡ **Monitoraggio Risorse**: CPU e RAM consumate dal nodo e dai singoli pod tramite Kubernetes Metrics Server.
- 🌐 **Web App & Health Check**: Controllo rapido della raggiungibilità HTTP e link diretti sia su rete LAN che Tailscale.
- 🔄 **Rollout Restart con 1 tap**: Menu con pulsanti interattivi per riavviare qualsiasi applicazione.
- 📜 **Lettura Log**: Ultime righe di log di qualsiasi deployment (con oscuramento automatico dei segreti).
- ⚖️ **Scaling Repliche**: Accensione e spegnimento dei singoli servizi o di tutto l'HomeLab (con conferma).
- ⚠️ **Eventi Cluster**: Diagnosi immediata di errori o avvisi nei namespace consentiti.

## Sicurezza

- **Solo utenti autorizzati**: il bot risponde solo ai Telegram User ID in `allowed_user_ids`, e solo in **chat privata**. Gli altri messaggi vengono ignorati in silenzio (e registrati nel log).
- **Nessuna iniezione di argomenti**: namespace e nomi dei deployment vengono validati (formato RFC 1123) prima di arrivare a `kubectl`; i namespace devono essere in `allowed_namespaces`.
- **Permessi minimi su Kubernetes**: `rbac.yaml` crea un ServiceAccount dedicato con i soli permessi necessari (vedi sotto). Senza `kubeconfig` dedicato il bot usa le tue credenziali e lo segnala all'avvio.
- **Azioni di massa con conferma**: "Accendi/Spegni tutto" richiede una conferma che scade dopo 60 secondi.
- **Niente comandi "vecchi"**: all'avvio vengono scartati i comandi ricevuti mentre il bot era spento.
- **Segreti oscurati**: log ed eventi passano da un filtro che oscura password, token, header `Authorization`, credenziali negli URL e JWT. È un filtro best-effort: evita di loggare segreti nelle app.
- **File locali protetti**: `config.json` e il kubeconfig devono avere permessi `600` (il bot avvisa se non è così); il lock file sta in `$XDG_RUNTIME_DIR`.

## Configurazione

Copia `config.example.json` in `config.json`, inserisci il token del bot ottenuto da `@BotFather` e il tuo User ID, poi restringi i permessi:
```bash
cp config.example.json config.json
chmod 600 config.json
```

| Chiave | Descrizione |
|---|---|
| `bot_token` | Token del bot Telegram |
| `allowed_user_ids` | User ID Telegram autorizzati (lista vuota = nessuno) |
| `server_lan_ip` / `server_tailscale_ip` | IP usati per link e health check delle web app |
| `default_namespace` | Namespace gestito (scale, restart, log) |
| `allowed_namespaces` | Namespace aggiuntivi in sola lettura (pod ed eventi) |
| `kubeconfig` | Percorso del kubeconfig del ServiceAccount dedicato |

## ServiceAccount con permessi minimi

```bash
kubectl apply -f rbac.yaml

# Genera un kubeconfig per il ServiceAccount
SERVER=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
CA=$(kubectl -n cluster-bot get secret cluster-bot-token -o jsonpath='{.data.ca\.crt}')
TOKEN=$(kubectl -n cluster-bot get secret cluster-bot-token -o jsonpath='{.data.token}' | base64 -d)

umask 077
cat > ~/.kube/cluster-bot.kubeconfig <<EOF
apiVersion: v1
kind: Config
clusters:
- name: k3s
  cluster:
    server: ${SERVER}
    certificate-authority-data: ${CA}
users:
- name: cluster-bot
  user:
    token: ${TOKEN}
contexts:
- name: cluster-bot
  context: {cluster: k3s, user: cluster-bot, namespace: homelab}
current-context: cluster-bot
EOF

# Verifica: deve rispondere "no"
kubectl --kubeconfig ~/.kube/cluster-bot.kubeconfig auth can-i delete pods -n homelab
```

Per revocare l'accesso: `kubectl delete -f rbac.yaml` (invalida anche il token).

## Avvio come Servizio Systemd (all'avvio del PC)

```bash
# Avvio manuale per test
python3 bot.py

# Installazione come servizio utente
cp cluster-bot.service.example ~/.config/systemd/user/cluster-bot.service
systemctl --user daemon-reload
systemctl --user enable --now cluster-bot.service

# Verifica stato e log
systemctl --user status cluster-bot.service
journalctl --user -u cluster-bot.service -f
```
