# Controlli dello Scanner

Lo scanner esegue controlli automatizzati verso ogni target. I controlli sono raggruppati per categoria e mappati sugli articoli dell'Art. 21 della direttiva NIS2.

## Severità

Un finding che pubblica un vettore CVSS v3.1 ha come etichetta la fascia di quel vettore, come la definisce la Table 14 della specifica: Low da 0.1 a 3.9, Medium da 4.0 a 6.9, High da 7.0 a 8.9, Critical da 9.0 a 10.0. Il punteggio è calcolato dal vettore, e un test fallisce se etichetta e vettore non coincidono. Un finding senza vettore d'attacco, come un dominio in scadenza o una chiave CA di cui Chrome smetterà di fidarsi, non pubblica vettore né punteggio CVSS; la sua etichetta è indicata con il controllo. Ogni finding abbassa il punteggio del suo host di 50 (CRITICAL), 20 (HIGH), 10 (MEDIUM) o 5 (LOW).

## Scansione delle Porte (Port Scanning)

Scansiona la presenza di porte aperte sui seguenti servizi:

| Porta | Servizio |
|---|---|
| 21 | FTP |
| 22 | SSH |
| 23 | Telnet |
| 53 | DNS |
| 80 | HTTP |
| 443 | HTTPS |
| 445 | SMB |
| 3306 | MySQL |
| 3389 | RDP |
| 5432 | PostgreSQL |
| 6379 | Redis |
| 8080 | HTTP Alternate |
| 8443 | HTTPS Alternate |
| 27017 | MongoDB |

Ogni porta viene sondata con una connessione TCP asincrona (timeout di 2 secondi). Vengono generati finding per l'esposizione di porte di gestione (SSH, RDP, Telnet, SMB), protocolli in chiaro (FTP, HTTP, Telnet) e porte relative ai database (MySQL, PostgreSQL, Redis, MongoDB).

**Mappatura NIS2**: Art. 21(e) — acquisizione sicura, 21(h) — crittografia e sicurezza di rete.

## TLS/SSL

- **Rilevamento versione protocollo**: si connette alla porta 443/8443 e legge la versione TLS negoziata.
- **Sondaggio versioni deboli**: tenta connessioni forzando singolarmente TLS 1.0 e TLS 1.1. Segnala il server se accetta queste versioni deprecate.
- **Rilevamento cipher**: riporta la suite di cifratura negoziata nella connessione principale.
- **Validazione certificato**: usa il modulo `ssl` di Python per recuperare il certificato del server. Verifica l'affidabilità della catena e la corrispondenza dell'hostname. Una catena che non si valida e un certificato che non copre l'hostname sono entrambi HIGH, da un unico vettore CVSS v3.1 (`AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N`, 7.4), nella scansione e nella pagina certificati. Il certificato viene letto senza verificarlo, così anche uno scaduto, self-signed o non attendibile viene descritto e segnalato; la fiducia si valuta su una connessione separata che verifica. Un certificato scaduto è segnalato come scaduto e non anche come catena che non si valida, e l'analisi dei certificati (`POST /api/v1/certificates/check`) fa lo stesso con un certificato self-signed. Un certificato scaduto è HIGH da un unico vettore CVSS v3.1 (`AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:H`, 8.2) nella scansione e nell'analisi dei certificati, e anche l'avviso dell'analisi per un certificato che scade entro 7 giorni è HIGH: un certificato che funziona ancora non può essere più grave di uno scaduto.
- **Inventario delle chiavi della catena**: legge la chiave pubblica di ogni certificato della catena (algoritmo, dimensione RSA o curva EC, posizione). Usa il percorso verificato con il trust store dello scanner, che include la radice; se la catena non si verifica, la catena come inviata dal server. La fonte è indicata nel finding, e il percorso costruito da un browser può essere diverso in presenza di certificati cross-signed. Se la catena non è leggibile il risultato è indeterminato e un finding INFO lo dichiara.
- **Chiave CA ECDSA P-256** (HIGH): un certificato intermedio o radice con chiave P-256. Chrome smette di fidarsi delle chiavi CA ECDSA P-256 dal 2027-03-15 e mostra un'interstitial a tutta pagina per i siti la cui catena porta a una CA di questo tipo ([Chrome Security Team, 2026-12-03](https://blog.google/security/keeping-https-connections-safe-in-chrome/)). Una catena che non si valida è già HIGH in questo motore. La chiave della foglia è fuori da questa regola e non viene segnalata.
- **Chiave RSA sotto i 2048 bit** (HIGH), in qualsiasi posizione: i Baseline Requirements del CA/Browser Forum (6.1.5) richiedono almeno 2048 bit, e NIST SP 800-131A Rev. 2 non ammette RSA sotto i 2048 bit per la generazione di firme.
- **Scambio di chiavi ibrido post-quantum** (INFO, MEDIUM sugli asset ad alto rischio quantistico): una connessione TLS 1.3 in più offre solo `X25519MLKEM768`, il gruppo che combina X25519 con ML-KEM-768 ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)). Se l'handshake si completa, il server lo accetta e non viene segnalato nulla. Un alert TLS, che è anche ciò che invia un server senza TLS 1.3, produce un finding INFO. Ogni altro errore, o uno scanner che non può offrire il gruppo, produce un finding INFO che dichiara il controllo non valutato. Il probe richiede Python 3.15 o successivo e OpenSSL 3.5 o successivo. Il finding riporta anche il gruppo negoziato da un client con le impostazioni predefinite sulla connessione di lettura. Il rifiuto è MEDIUM invece che INFO su un asset che la BIA indica come dipendenza di un processo i cui dati devono restare riservati per 10 anni o più: l'API scrive questi asset nella configurazione della scansione (`pq_high_risk_targets`) quando la scansione viene creata, e lo scanner confronta ogni host per nome, per indirizzo o per indirizzo compreso in un intervallo. Una scansione fatta con lo strumento MCP su un singolo target non porta questa lista.
  - Il finding è INFO perché il suo peso dipende da quanto a lungo devono restare riservati i dati del servizio, cosa che una scansione non vede. La [EU PQC Coordinated Implementation Roadmap](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography) v1.1 (2025) descrive gli attacchi "store now, decrypt later" (sez. 2) e raccomanda soluzioni ibride standardizzate (sez. 4.1). Considera ad alto rischio quantistico i dati che devono restare riservati per 10 anni o più, da proteggere entro la fine del 2030 (sez. 4.2 e 5).

**Mappatura NIS2**: Art. 21(h) — crittografia.

## Header di Sicurezza HTTP

Lo scanner esegue una richiesta HTTP GET alla root di ogni dominio e ispeziona gli header della risposta.

### Header richiesti

| Header | Scopo | Finding se assente |
|---|---|---|
| `Strict-Transport-Security` | Impone HTTPS, impedisce downgrade di protocollo (HSTS) | Medium |
| `Content-Security-Policy` | Restringe le origini delle risorse, mitiga XSS e injection | Medium |
| `X-Frame-Options` | Previene il clickjacking tramite embedding in iframe | Medium |

### Header che divulgano informazioni

Lo scanner cattura questi header quando presenti e li include nel dettaglio del finding. La loro presenza è informativa — rivelano dettagli sullo stack tecnologico utili agli attaccanti.

| Header | Cosa rivela |
|---|---|
| `Server` | Nome e versione del web server |
| `X-Powered-By` | Runtime o framework |
| `X-AspNet-Version` | Versione ASP.NET |
| `X-Generator` | CMS o generatore |

**Mappatura NIS2**: Art. 21(e) — acquisizione e sviluppo sicuri.

## Sicurezza DNS

I controlli DNS utilizzano `dnspython` e sono eseguiti in un thread executor per evitare di bloccare il loop asincrono.

- **DNSSEC**: interroga i record `DNSKEY` sul dominio. Se presenti, DNSSEC viene segnalato come abilitato.
- **Trasferimento di zona (AXFR)**: risolve i record NS del dominio, quindi tenta un trasferimento AXFR verso ciascun nameserver. Segnala il dominio se uno qualsiasi dei nameserver lo consente.
- **SPF**: interroga i record TXT del dominio e cerca un record che inizi con `v=spf1`.
- **DMARC**: interroga i record TXT su `_dmarc.<dominio>` e cerca un record che inizi con `v=DMARC1`.

I controlli DNS vengono eseguiti solo quando il target è un dominio (non un indirizzo IP o un range CIDR).

**Mappatura NIS2**: Art. 21(e) — configurazione di rete sicura.

## Conformità Legale

I controlli legali utilizzano `playwright` (browser headless) per renderizzare la pagina e analizzare il DOM. Vengono eseguiti solo sui domini principali e sui sottodomini `www.`, non sugli indirizzi IP o sui sottodomini dei servizi.

- **P.IVA (Partita IVA)**: cerca un pattern di Partita IVA italiana (11 cifre) nel contenuto della pagina. Requisito obbligatorio per i siti commerciali in Italia.
- **Privacy policy**: cerca parole chiave come "privacy policy", "informativa privacy" all'interno della pagina renderizzata.
- **Cookie banner**: cerca parole chiave relative al consenso dei cookie ("cookie", "accetta", "accept cookies", "gestisci cookie", ecc.) nella pagina renderizzata.

**Mappatura NIS2**: Art. 21(a) — policy di rischio e governance.

## Rilevamento Segreti

Scansiona il corpo HTML delle risposte HTTP alla ricerca di segreti esposti. Lo scanner verifica l'eventuale presenza dei seguenti pattern (definiti in `secrets.py`):

| Pattern | Descrizione |
|---|---|
| `AKIA[0-9A-Z]{16}` | Chiavi di accesso AWS |
| `aws_secret_access_key = ...` | Chiavi segrete AWS |
| `-----BEGIN (RSA\|EC\|DSA) PRIVATE KEY-----` | Chiavi private (RSA, EC, DSA) |
| `ghp_[a-zA-Z0-9]{36}` | Personal access token di GitHub |
| `api[_-]?key[:=] ...` | Assegnazioni generiche di chiavi API (valori di oltre 20 caratteri) |
| `eyJ...` (tre segmenti Base64 separati da punti) | Token JWT nel codice sorgente della pagina |

**Mappatura NIS2**: Art. 21(e) — pratiche di sviluppo sicuro.

## WHOIS

- **Scadenza del dominio** (HIGH, senza vettore CVSS): utilizza `python-whois` per recuperare la data di scadenza del dominio. Segnala i domini in scadenza entro 30 giorni.

I controlli WHOIS vengono eseguiti solo quando il target è un dominio.

## Rilevamento WAF/CDN

Rileva la presenza di Web Application Firewall e provider CDN abbinando gli header di risposta e i valori dei cookie a indicatori noti:

- Cloudflare (header cf-ray, cookie __cfduid)
- Akamai (header x-akamai)
- AWS CloudFront (header x-amz-cf-id)
- Fastly (header x-fastly)
- Incapsula/Imperva (cookie incap_ses, visid_incap)
- Sucuri (header x-sucuri-id)

## File Sensibili

Effettua un sondaggio per file che non dovrebbero essere accessibili pubblicamente:

| Percorso | Logica di Rilevamento |
|---|---|
| `/.git/HEAD` | Restituisce 200 e il body contiene `ref: refs/` |
| `/.env` | Restituisce 200 e il body contiene `=` |

Le risposte vengono convalidate per evitare falsi positivi derivanti da pagine 404 personalizzate che restituiscono HTTP 200.

## security.txt

Verifica la presenza di `/.well-known/security.txt` secondo la RFC 9116. In caso il percorso well-known non restituisca un codice 200, ricade su `/security.txt`.

## Subresource Integrity (SRI)

Analizza il body HTML in cerca di tag `<script>` esterni (quelli con l'attributo `src` che puntano a un host differente). Segnala gli script che non includono un attributo `integrity` (SRI).

## Sicurezza dei Cookie

Analizza gli header `Set-Cookie` presenti nella risposta HTTP:

- Flag **Secure**: il cookie dovrebbe essere inviato solo tramite HTTPS.
- Flag **HttpOnly**: il cookie non dovrebbe essere accessibile tramite JavaScript.
- Attributo **SameSite**: protezione dalle vulnerabilità CSRF.

## Engine di Conformità

Terminati i controlli, il motore di conformità trasforma i finding in un punteggio.

Il calcolo è **per host, poi mediato sugli host che hanno risposto** — non per
articolo NIS2. Ogni host parte da 100 e ogni finding su di esso sottrae:

| Gravità | Detrazione |
|---|---|
| CRITICAL | −50 |
| HIGH | −20 |
| MEDIUM | −10 |
| LOW | −5 |
| INFO | nessuna: i finding informativi non muovono il punteggio |

Il punteggio di un host non scende sotto 0, e il punteggio della scansione è la
media dei punteggi degli host su `active_hosts` (quelli che hanno risposto).

**Una scansione che non ha valutato nulla non ha punteggio.** Entrambi i modi in
cui questo accade — nessun target risolto, oppure target che non hanno mai
risposto — producevano 100/100, che si legge come un certificato di buona salute
per una scansione che non ha osservato niente. Ora il punteggio è `null` e porta
con sé la motivazione.

Insieme al punteggio l'engine salva sulla scansione uno snapshot
`compliance_matrix`, che mappa i finding sui sotto-paragrafi dell'Art. 21(2).

Il numero va letto con prudenza: 70 significa che ci sono finding aperti
rilevanti, non che l'organizzazione è conforme al 70% alla direttiva.
