# Riferimento API

La Piattaforma NIS2 espone un'API REST all'indirizzo `http://localhost:8000`. Tutte le rotte sono precedute dal prefisso `/api/v1/`. La documentazione interattiva OpenAPI è disponibile in `/docs` (Swagger UI) e `/redoc` (ReDoc).

Tutti gli endpoint restituiscono JSON. Due modalità di autenticazione sono accettate su ogni rotta protetta:

- **Sessione con Cookie (web)** — Cookie `access_token` httpOnly impostato da `/auth/login` o `/auth/register`. Le richieste che modificano lo stato devono inviare nuovamente il cookie `csrf_token` tramite l'header `X-CSRF-Token` (pattern double-submit).
- **Token Bearer (SDK / CLI)** — Header `Authorization: Bearer <jwt>`. I token emessi da `/auth/login` sono validi; in questa modalità può essere utilizzato lo stesso access token del cookie.

Gli endpoint di sola lettura sotto **scansioni / findings / asset** accettano inoltre una **Chiave API** a lunga scadenza nel formato `Authorization: Bearer nis2_…` (nessun cookie richiesto). Le chiavi vengono emesse tramite `POST /api/v1/api-keys` (solo admin) e il valore grezzo viene mostrato una sola volta. Gli endpoint di mutazione (POST / PATCH / DELETE) su tali risorse richiedono comunque una sessione: le colonne di audit log e `created_by` necessitano infatti di un'identità utente a cui attribuire la modifica.

## Autenticazione

| Metodo | Percorso | Descrizione | Auth |
|---|---|---|---|
| POST | `/api/v1/auth/register` | Registra un nuovo utente e crea un'organizzazione. Restituisce token di accesso e di aggiornamento (impostati anche come cookie httpOnly per il client web) | No |
| POST | `/api/v1/auth/login` | Ottiene i token di accesso e di aggiornamento | No |
| POST | `/api/v1/auth/refresh` | Ruota il token di accesso utilizzando il cookie del token di aggiornamento. I refresh token sono monouso (jti tracciato in `revoked_tokens`); il riutilizzo di uno di essi revoca l'intera famiglia | No |
| POST | `/api/v1/auth/logout` | Pulisce i cookie e revoca il token di aggiornamento | Sì |
| GET | `/api/v1/auth/me` | Ottiene il profilo dell'utente corrente | Sì |
| PATCH | `/api/v1/auth/me` | Aggiorna il profilo dell'utente corrente (nome / locale / avatar). **Non** accetta `current_password` / `new_password` — vedi `/auth/change-password` | Sì |
| POST | `/api/v1/auth/change-password` | Cambia la password dell'utente. Verifica `current_password`, esegue l'hash di `new_password`, marca la data in `password_changed_at` (invalidando alla prima richiesta tutte le altre sessioni attive) e riemette i cookie per questa sessione. Rate limit: `5/min/IP` | Sì |
| POST | `/api/v1/auth/forgot-password` | Avvia il flusso di ripristino via email. Restituisce sempre 204 a prescindere dall'esistenza dell'email, in modo da non permettere l'enumerazione degli utenti. Rate limit: `5/min/IP` | No |
| POST | `/api/v1/auth/reset-password` | Completa il flusso di ripristino con un token monouso (inviato out-of-band via email) e una nuova password. I token sono sottoposti ad hash sha256 a riposo, scadono dopo `RESET_TOKEN_TTL_MINUTES` (default 30) e un singolo 400 copre gli stati {sconosciuto, scaduto, usato} — impedendo attacchi oracolo. Rate limit: `10/min/IP` | No |
| POST | `/api/v1/auth/switch-org` | Cambia l'organizzazione attiva per la sessione corrente. Body: `{"organization_id": "<uuid>"}`. Valida che il chiamante sia membro dell'organizzazione target (altrimenti 403), dopodiché emette nuovi token access / refresh / csrf con il claim `org_id` aggiornato e ruota i cookie. Restituisce `TokenResponse` (stessa struttura di `/login`). Rate limit: `10/min/IP` | Sì |
| POST | `/api/v1/auth/accept-invite` | Attiva l'account di un utente invitato impostandone la password. Il token dell'invito è monouso | No |
| GET | `/api/v1/auth/me/export` | Esportazione GDPR Art. 15: tutto ciò che è conservato sull'utente chiamante, in JSON | Sì |
| DELETE | `/api/v1/auth/me` | Cancellazione GDPR Art. 17 dell'account dell'utente chiamante | Sì |
| POST | `/api/v1/auth/totp/setup` | Avvia la registrazione TOTP/MFA. Restituisce l'URI di provisioning; il seed è cifrato a riposo con `DATA_ENCRYPTION_KEY` | Sì |
| POST | `/api/v1/auth/totp/verify` | Conferma la registrazione (o una sfida di login) con un codice a 6 cifre | Sì |
| POST | `/api/v1/auth/totp/disable` | Disattiva TOTP/MFA per l'utente chiamante | Sì |

## Scansioni

Legenda colonna `Auth`: **Sessione** = cookie o `Bearer <jwt>`. **Chiave API** = ammesso anche `Bearer nis2_…` (cookie non richiesto).

| Metodo | Percorso | Descrizione | Auth |
|---|---|---|---|
| GET | `/api/v1/scans` | Elenca le scansioni per l'organizzazione corrente. Filtrabile tramite `status`. Impaginato | Sessione o Chiave API |
| POST | `/api/v1/scans` | Crea e accoda una nuova scansione | Sessione |
| GET | `/api/v1/scans/{scan_id}` | Ottiene i dettagli e lo stato della scansione | Sessione o Chiave API |
| DELETE | `/api/v1/scans/{scan_id}` | Elimina una scansione e i relativi finding (solo admin) | Sessione |
| GET | `/api/v1/scans/{scan_id}/results` | Elenca i risultati grezzi di una scansione. Impaginato | Sessione o Chiave API |
| GET | `/api/v1/scans/{scan_id}/findings` | Elenca i finding di una scansione. Impaginato | Sessione o Chiave API |
| POST | `/api/v1/scans/{scan_id}/cancel` | Annulla una scansione in coda o in esecuzione | Sessione |
| GET | `/api/v1/scans/{scan_id}/compare/{other_id}` | Confronta due scansioni: scarto del punteggio, finding nuovi/risolti/persistenti | Sessione o Chiave API |

## Risultati (Findings)

| Metodo | Percorso | Descrizione | Auth |
|---|---|---|---|
| GET | `/api/v1/findings` | Elenca tutti i finding. Filtrabile per `severity`, `status`, `category`. Impaginato | Sessione o Chiave API |
| GET | `/api/v1/findings/stats` | Ottiene il conteggio dei finding raggruppati per gravità e stato | Sessione o Chiave API |
| GET | `/api/v1/findings/{finding_id}` | Ottiene i dettagli del finding | Sessione o Chiave API |
| PATCH | `/api/v1/findings/{finding_id}` | Aggiorna lo stato del finding o la nota di risoluzione | Sessione |
| POST | `/api/v1/findings/bulk-update` | Aggiornamento in massa (bulk) dello stato per più finding | Sessione |

## Asset

| Metodo | Percorso | Descrizione | Auth |
|---|---|---|---|
| GET | `/api/v1/assets` | Elenca gli asset dell'organizzazione corrente. Impaginato | Sessione o Chiave API |
| POST | `/api/v1/assets` | Crea un nuovo asset | Sessione |
| GET | `/api/v1/assets/{asset_id}` | Ottiene i dettagli dell'asset | Sessione o Chiave API |
| PATCH | `/api/v1/assets/{asset_id}` | Aggiorna un asset | Sessione |
| DELETE | `/api/v1/assets/{asset_id}` | Elimina un asset | Sessione |
| POST | `/api/v1/assets/import` | Importa asset da un file CSV | Sessione |
| POST | `/api/v1/assets/{asset_id}/verification/start` | Emette una sfida DNS TXT che prova il controllo di un dominio. Restituisce nome e valore del record da pubblicare | Admin/Auditor |
| POST | `/api/v1/assets/{asset_id}/verification/check` | Cerca il record della sfida e, se lo trova, marca l'asset come `verified` | Admin/Auditor |
| POST | `/api/v1/assets/{asset_id}/attest` | Per indirizzi IP e intervalli CIDR, che non hanno un DNS con cui provare nulla: una dichiarazione di autorità nominativa e datata, registrata nell'audit log. Rifiutata per i domini, che hanno evidenze disponibili | Admin |

## Pianificazioni (Schedules)

| Metodo | Percorso | Descrizione | Auth |
|---|---|---|---|
| GET | `/api/v1/schedules` | Elenca le pianificazioni di scansione | Sì |
| POST | `/api/v1/schedules` | Crea una pianificazione (espressione cron). Solo admin o auditor | Sì |
| PATCH | `/api/v1/schedules/{schedule_id}` | Aggiorna una pianificazione | Sì |
| DELETE | `/api/v1/schedules/{schedule_id}` | Elimina una pianificazione | Sì |
| POST | `/api/v1/schedules/{schedule_id}/run` | Attiva immediatamente un'esecuzione manuale della pianificazione | Sì |

## Report

| Metodo | Percorso | Descrizione | Auth |
|---|---|---|---|
| POST | `/api/v1/reports/generate` | Accoda la generazione del report. Parametri: `scan_id`, `format` (pdf, html, markdown, json, csv, junit). Restituisce un `task_id`. **Deduplicazione**: richieste identiche entro 5 min restituiscono il `task_id` esistente con `deduplicated: true`. Rate limit `5/min/IP`. Il report è renderizzato nella lingua dell'utente | Sì |
| GET | `/api/v1/reports/status/{task_id}` | Controlla lo stato della generazione del report tramite ID del task Celery | Sì |
| GET | `/api/v1/reports/download/{task_id}` | Scarica un report generato | Sì |

## Organizzazioni

| Metodo | Percorso | Descrizione | Auth |
|---|---|---|---|
| GET | `/api/v1/organizations` | Elenca le organizzazioni a cui appartiene l'utente corrente | Sì |
| POST | `/api/v1/organizations` | Crea una nuova organizzazione | Sì |
| GET | `/api/v1/organizations/{org_id}` | Ottiene i dettagli dell'organizzazione | Sì |
| PATCH | `/api/v1/organizations/{org_id}` | Aggiorna le impostazioni dell'organizzazione (solo admin) | Sì |
| GET | `/api/v1/organizations/{org_id}/members` | Elenca i membri dell'organizzazione | Sì |
| POST | `/api/v1/organizations/{org_id}/members` | Invita un membro tramite email (solo admin) | Sì |
| PATCH | `/api/v1/organizations/{org_id}/members/{member_id}` | Aggiorna il ruolo di un membro (solo admin) | Sì |
| DELETE | `/api/v1/organizations/{org_id}/members/{member_id}` | Rimuove un membro (solo admin). Non può rimuovere l'ultimo admin | Sì |

## Integrità (Health)

| Metodo | Percorso | Descrizione | Auth |
|---|---|---|---|
| GET | `/api/v1/health` | Controllo di liveness. Restituisce `{"status": "ok"}` | No |
| GET | `/api/v1/health/ready` | Controllo di readiness. Testa la connettività al database e Redis | No |
| GET | `/api/v1/health/live` | Alias esplicito di liveness, per la convenzione di denominazione k8s | No |

## Certificati

| Metodo | Percorso | Descrizione | Auth |
|---|---|---|---|
| POST | `/api/v1/certificates/check` | Analisi profonda dei certificati per un singolo dominio. Restituisce catena, OCSP, log CT, forza della chiave, punteggio da 0-100 | Sì |
| POST | `/api/v1/certificates/bulk-check` | Analizza fino a 50 domini in blocco con statistiche riepilogative | Sì |
| GET | `/api/v1/certificates/ct-logs/{domain}` | Interroga i registri di Certificate Transparency via crt.sh | Sì |

## Remediation

| Metodo | Percorso | Descrizione | Auth |
|---|---|---|---|
| GET | `/api/v1/remediation/playbooks` | Elenca tutti i playbook di remediation disponibili | No |
| GET | `/api/v1/remediation/playbooks/{id}` | Ottiene l'intero playbook con step, config e stime dell'effort | No |
| GET | `/api/v1/remediation/for-finding/{finding_id}` | Assegna automaticamente il playbook migliore per uno specifico finding | Sì |
| GET | `/api/v1/remediation/estimate/{scan_id}` | Calcola l'effort e il costo totale della remediation per l'intera scansione | Sì |
| POST | `/api/v1/remediation/explain/{finding_id}` | Spiegazione potenziata dall'AI del finding. Prova prima il LLM locale, poi OpenAI, infine ricade sui playbook | Sì |

## Incidenti

| Metodo | Percorso | Descrizione | Auth |
|---|---|---|---|
| GET | `/api/v1/incidents/taxonomy` | Tassonomia degli incidenti NIS2 (tipi, gravità, stati): il vocabolario condiviso da form ed esportazione ACN | Sì |
| POST | `/api/v1/incidents` | Segnala un incidente (Tassonomia Art. 23 CSIRT) | Sì |
| GET | `/api/v1/incidents` | Elenca gli incidenti dell'organizzazione | Sì |
| GET | `/api/v1/incidents/{id}` | Dettagli di un incidente | Sì |
| PATCH | `/api/v1/incidents/{id}` | Aggiorna i dettagli o lo stato dell'incidente | Sì |
| DELETE | `/api/v1/incidents/{id}` | Elimina un incidente | Admin |
| POST | `/api/v1/incidents/{id}/export` | Produce il pacchetto di notifica ACN/CSIRT per l'incidente | Admin/Auditor |
| GET | `/api/v1/incident-monitor` | Monitor delle scadenze Art. 23: incidenti con i conti alla rovescia 24h/72h/1 mese calcolati dal server (`seconds_remaining` / `breached`) | Sì |
| GET | `/api/v1/incident-monitor/{id}` | Singolo incidente con lo stato calcolato delle sue scadenze Art. 23 | Sì |
| POST | `/api/v1/incident-monitor` | Avvia l'orologio Art. 23 su un incidente: registra il momento di rilevazione da cui decorrono le scadenze 24h / 72h / 1 mese | Sì |
| PATCH | `/api/v1/incident-monitor/{id}` | Aggiorna l'incidente monitorato | Admin/Auditor |
| DELETE | `/api/v1/incident-monitor/{id}` | Interrompe il monitoraggio dell'incidente | Admin |
| POST | `/api/v1/incident-monitor/{id}/submissions` | Registra l'avvenuto invio di una notifica. L'Art. 23(4)(d) àncora la relazione finale alla notifica, non alla rilevazione: è questo a rendere corretta l'ultima scadenza | Admin/Auditor |

## Governance

| Metodo | Percorso | Descrizione | Auth |
|---|---|---|---|
| GET | `/api/v1/governance` | Ottiene i 34 elementi della checklist NIS2 Art. 21 con stati e statistiche | Sì |
| PATCH | `/api/v1/governance/{item_id}` | Aggiorna una voce della checklist (stato / responsabile / evidenza) | Sì |
| POST | `/api/v1/governance/seed` | Popola la checklist dal template di governance | Sì |
| POST | `/api/v1/governance/sync-template` | Aggiunge le voci del template mancanti e aggiorna il testo delle altre per codice voce; stato, responsabile ed evidenze restano (admin) | Sì |
| GET | `/api/v1/governance/score` | Punteggio di conformità pesato (CRITICAL×3 / HIGH×2 / MEDIUM×1) | Sì |
| POST | `/api/v1/governance/sync-risk` | Il **ponte** scanner→conformità: importa i finding aperti come evidenza ed eleva le voci della checklist interessate | Sì |
| GET | `/api/v1/governance/risk-summary` | Segnali di rischio per sotto-paragrafo, derivati dai finding aperti | Sì |
| POST | `/api/v1/governance/bulk-update` | Aggiorna più voci della checklist in una sola richiesta | Sì |
| GET | `/api/v1/governance/subparagraphs` | Catalogo dei sotto-paragrafi dell'Art. 21(2) riconosciuti | Sì |
| GET | `/api/v1/governance/by-subparagraph` | Voci della checklist raggruppate per sotto-paragrafo dell'Art. 21(2) | Sì |

## Delibere degli organi

Decisioni degli organi di amministrazione e direttivi (D.Lgs 138/2024, art. 23; NIS2 Art. 20). Il registro è di sola aggiunta: non esistono PATCH né DELETE, e il ruolo del database usato dall'applicazione non ha UPDATE né DELETE sulla tabella. Una correzione è una nuova delibera il cui `supersedes_id` indica quella che sostituisce; restano leggibili entrambe.

| Metodo | Percorso | Descrizione | Auth |
|---|---|---|---|
| GET | `/api/v1/board-decisions` | Il registro, dalla più recente, con `superseded_by` sulle delibere sostituite. Filtri: `governance_item` (es. `G-03`), `acn_measure` (es. `GV.PO-01`) | Sì |
| GET | `/api/v1/board-decisions/coverage` | Per ciascuna delle otto misure ACN che richiedono l'approvazione degli organi (Determinazione 379907/2025, allegati 1 e 2), la data dell'ultima delibera in vigore | Sì |
| GET | `/api/v1/board-decisions/{id}` | Una delibera | Sì |
| POST | `/api/v1/board-decisions` | Registra una delibera: `decided_on` (non nel futuro), `body`, `kind`, `title`, `text`, e facoltativi `minutes_ref`, `governance_items`, `acn_measures`, `supersedes_id`. Sostituire una delibera già sostituita restituisce 409 | Admin/Auditor |

## Chiavi API

| Metodo | Percorso | Descrizione | Auth |
|---|---|---|---|
| GET | `/api/v1/api-keys` | Elenca le chiavi API dell'organizzazione (admin o auditor) | Sì |
| POST | `/api/v1/api-keys` | Crea una nuova chiave API (solo admin). Il token grezzo è mostrato solo una volta | Sì |
| DELETE | `/api/v1/api-keys/{key_id}` | Revoca una chiave API (solo admin) | Sì |

## Canali di Notifica

| Metodo | Percorso | Descrizione | Auth |
|---|---|---|---|
| GET | `/api/v1/notification-channels` | Elenca i canali dell'organizzazione. Le credenziali non vengono mai restituite | Sì |
| POST | `/api/v1/notification-channels` | Crea un canale (email / webhook / Slack). La credenziale è cifrata a riposo con `DATA_ENCRYPTION_KEY` | Admin |
| PATCH | `/api/v1/notification-channels/{channel_id}` | Aggiorna un canale | Admin |
| DELETE | `/api/v1/notification-channels/{channel_id}` | Elimina un canale | Admin |
| POST | `/api/v1/notification-channels/{channel_id}/test` | Invia una notifica di prova attraverso il canale | Admin |

## Audit Log

| Metodo | Percorso | Descrizione | Auth |
|---|---|---|---|
| GET | `/api/v1/audit-logs` | Elenca le voci di audit per l'organizzazione. Filtrabile. Impaginato | Sì |

## Fornitori (Supply Chain, Art. 21(2)(d))

| Metodo | Percorso | Descrizione | Auth |
|---|---|---|---|
| GET | `/api/v1/vendors` | Elenca i fornitori dell'organizzazione, ordinati per criticità | Sì |
| POST | `/api/v1/vendors` | Registra un nuovo fornitore/supplier | Sì |
| GET | `/api/v1/vendors/stats` | Panoramica del rischio della supply chain | Sì |
| GET | `/api/v1/vendors/{vendor_id}` | Dettagli del fornitore | Sì |
| GET | `/api/v1/vendors/{vendor_id}/score` | Punteggio di rischio della catena di fornitura per un singolo fornitore, con i fattori che lo compongono | Sì |
| POST | `/api/v1/vendors/{vendor_id}/score/apply` | Salva il punteggio calcolato sulla scheda del fornitore | Admin/Auditor |
| PATCH | `/api/v1/vendors/{vendor_id}` | Aggiorna dettagli, stato o assessment di sicurezza | Sì |
| DELETE | `/api/v1/vendors/{vendor_id}` | Rimuove un fornitore | Sì |
| GET | `/api/v1/vendors/score-formula` | La formula di punteggio del rischio fornitori applicata dalla piattaforma, pubblicata perché un punteggio possa essere verificato a mano | Sì |

Campi post-quantum, come la voce di governance G-34 chiede che il contratto li indichi: `pqc_roadmap_received_on` (data, non futura; vuota se la roadmap non è arrivata), `pqc_contract_clause` (booleano, predefinito false), `pqc_migration_deadline` (la data a cui il fornitore si è impegnato) e `pqc_cost_bearer` (`supplier`, `customer` o `shared`). Non entrano nel punteggio di rischio del fornitore.

`contract_expiry`, `last_audit_date` e `next_audit_date` sono timestamp. Un valore inviato senza fuso orario, come il giorno `2027-01-31` che invia il form web, vale come mezzanotte UTC.

## Analisi di Impatto Aziendale (BIA)

| Metodo | Percorso | Descrizione | Auth |
|---|---|---|---|
| GET | `/api/v1/bia` | Elenca i processi aziendali dell'organizzazione | Sì |
| POST | `/api/v1/bia` | Registra un processo aziendale per la BIA | Sì |
| GET | `/api/v1/bia/matrix` | Matrice d'impatto BIA | Sì |
| GET | `/api/v1/bia/{process_id}` | Dettagli del processo aziendale | Sì |
| PATCH | `/api/v1/bia/{process_id}` | Aggiorna un processo aziendale (RTO / RPO / criticità / dipendenze) | Sì |
| DELETE | `/api/v1/bia/{process_id}` | Rimuove un processo aziendale | Sì |

`confidentiality_years` (da 0 a 100, facoltativo) indica per quanti anni i dati del processo devono restare riservati. La matrice segna ogni processo con `high_quantum_risk` da 10 anni in su, come li considera la EU PQC Coordinated Implementation Roadmap v1.1 (2025, sez. 4.2 e 5), e le sue statistiche contano a parte `high_quantum_risk` e `confidentiality_not_assessed`.

`dependent_asset_ids` elenca gli asset da cui dipende un processo. Ognuno deve essere un asset dell'organizzazione, altrimenti la richiesta è rifiutata con 422 indicando quelli che non lo sono; i duplicati sono eliminati e una lista vuota svuota il campo. Quando si crea una scansione, a mano o da una pianificazione, gli asset di un processo con 10 o più anni di riservatezza sono scritti nel suo `config_snapshot` come `pq_high_risk_targets` (target e anni), e lo scanner segnala su di essi il rifiuto dello scambio di chiavi ibrido post-quantum come MEDIUM invece che INFO.

## Esportazione ACN (Italia)

| Metodo | Percorso | Descrizione | Auth |
|---|---|---|---|
| GET | `/api/v1/acn-export/art18` | Esporta i fornitori rilevanti NIS (Determinazione ACN 314287/2026, art. 18) in JSON con i cinque campi del comma 1 | Sì |
| GET | `/api/v1/acn-export/bia` | Esporta i dati BIA in JSON compatibile ACN | Sì |

## Scadenze di Conformità

| Metodo | Percorso | Descrizione | Auth |
|---|---|---|---|
| GET | `/api/v1/deadlines` | Timeline delle scadenze di conformità NIS2 | No |

## Emergenza CSIRT (Art. 23)

| Metodo | Percorso | Descrizione | Auth |
|---|---|---|---|
| POST | `/api/v1/csirt/emergency` | Genera il payload di Early Warning per l'Art. 23 a partire da dati minimi | Sì |

## MCP (Model Context Protocol)

| Metodo | Percorso | Descrizione | Auth |
|---|---|---|---|
| GET | `/api/v1/mcp/tools` | Elenca gli strumenti MCP esposti sul trasporto HTTP | Sì |
| POST | `/api/v1/mcp/call` | Invoca uno strumento MCP. Eredita lo stesso scoping RLS per organizzazione di ogni altro endpoint multi-tenant | Sì |

## Paginazione

Gli endpoint di elenco accettano i parametri di query `skip` (offset) e `limit` (dimensione pagina):

```
GET /api/v1/findings?skip=0&limit=50&severity=high
```

Le risposte includono un campo `total` per il conteggio non filtrato.

---

## Errori (Risposte)

Tutti gli errori seguono un formato coerente:

```json
{
  "detail": "Descrizione dell'errore"
}
```

| Codice | Significato |
|---|---|
| 400 | Bad request (errore di validazione) |
| 401 | Unauthorized (token mancante o non valido) |
| 403 | Forbidden (permessi insufficienti) |
| 404 | Risorsa non trovata |
| 409 | Conflitto (risorsa duplicata) |
| 422 | Entità non elaborabile (corpo della richiesta non valido) |
| 429 | Troppe richieste (rate limit raggiunto) |
| 500 | Errore interno del server |

---

## Esempi SDK

### Python (httpx)

```python
import httpx

BASE = "https://nis2.esempio.it/api/v1"

# Login e recupero dei token
resp = httpx.post(f"{BASE}/auth/login", json={
    "email": "utente@esempio.it",
    "password": "PasswordRobusta1!"
})
token = resp.json()["access_token"]
headers = {"Authorization": f"Bearer {token}"}

# Elenco dei finding ad alta gravità
findings = httpx.get(f"{BASE}/findings", params={"severity": "high"}, headers=headers)
print(findings.json())
```

### Con una chiave API

```bash
curl -s \
  -H "Authorization: Bearer nis2_<chiave>" \
  https://nis2.esempio.it/api/v1/findings?severity=critical | jq .
```
