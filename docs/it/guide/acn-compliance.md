# Italia: D.Lgs 138/2024 e ACN

Questa pagina documenta il modulo di recepimento nazionale italiano. La Direttiva NIS2 (UE 2022/2555) è recepita in Italia tramite il D.Lgs 138/2024. L'autorità nazionale competente è l'ACN (Agenzia per la Cybersicurezza Nazionale).

## Quadro normativo

| Riferimento | Descrizione | Stato piattaforma |
|-----------|-------------|----------------|
| **D.Lgs 138/2024** | Recepimento italiano NIS2 | Supportato |
| **Determinazione ACN 379907/2025** | Misure di sicurezza di base (allegati 1 e 2) e incidenti significativi di base (allegati 3 e 4) | Supportato |
| **Determinazione ACN 127434/2026** | Termini per i soggetti inseriti nell'elenco nel 2026 | Supportato |
| **Determinazione ACN 155238/2026** | Modello per l'elencazione e la categorizzazione delle attività e dei servizi (art. 30 D.Lgs 138/2024) | Non coperto |
| **Determinazione ACN 314287/2026** | Art. 18: elencazione dei fornitori rilevanti NIS (ha sostituito la Determinazione 127437/2026 dal 25 ottobre 2026) | Implementato: export con i cinque campi dell'art. 18, c. 1 |
| **Template BIA ACN** | Business Impact Analysis standardizzata | Modello interno presente; l'allineamento al modello ufficiale ACN avverrà dopo la sua pubblicazione |

## Mappatura Art. 21 (NIS2; art. 24 D.Lgs 138/2024)

La checklist di governance fa riferimento esplicitamente a tutti e 10 i sotto-paragrafi (a)-(j) dell'Art. 21 tramite un enum `subparagraph`. Ogni elemento porta il suo tag e l'API espone `/governance/by-subparagraph` per reportistica raggruppata. Diversi sotto-paragrafi sono fondamentalmente non automatizzabili (es. responsabilità del CdA, formazione, sicurezza HR) e vengono tracciati come *verifica manuale richiesta* nella checklist.

| Sotto-paragrafo Art. 21 | Ambito | Elementi |
|--------------------|-------|-------|
| (a) Policy di analisi dei rischi | Metodologia di risk assessment, aggiornamenti periodici | 2 |
| (b) Gestione incidenti | Rilevamento, risposta, notifica CSIRT, lesson learned | 1 |
| (c) Continuità aziendale | BCP, DRP, backup, test periodici | 4 |
| (d) Sicurezza della supply chain | Valutazione fornitori, contratti, monitoraggio fornitori | 2 |
| (e) Acquisizione e sviluppo sicuri | SDLC sicuro, code review, vulnerability management | 3 |
| (f) Valutazione di efficacia | Audit interni, KPI di sicurezza, penetration testing | 3 |
| (g) Igiene informatica e formazione | Awareness, simulazioni phishing, competenze team | 1 |
| (h) Crittografia | Policy crypto, gestione chiavi, algoritmi | 3 |
| (i) Sicurezza delle risorse umane | Onboarding/offboarding, screening, accessi privilegiati | 3 |
| (j) Autenticazione e controllo accessi | MFA, RBAC, PAM, SSO, log degli accessi | 2 |

## Determinazione 379907/2025 -- Misure di sicurezza di base

La Determinazione ACN 379907/2025 stabilisce le misure di sicurezza di base nell'allegato 1 (soggetti importanti) e nell'allegato 2 (soggetti essenziali). Per i soggetti inseriti nell'elenco nel 2026, la Determinazione ACN 127434/2026 fissa il termine per adottarle al **31 luglio 2027**.

La piattaforma offre una verifica automatizzata e continua delle seguenti misure tecniche:

| Categoria misura | Controlli automatizzati |
|-----------------|-----------------|
| Configurazione sicura servizi | Versione TLS, cipher suite, HSTS, CSP, X-Frame-Options |
| Gestione certificati | Validazione catena, OCSP, CT log, forza chiave, monitoraggio scadenze |
| Sicurezza DNS | DNSSEC, SPF, DMARC, DKIM, protezione da zone transfer |
| Controllo accessi rete | Analisi esposizione porte (14 porte critiche), hardening SSH |
| Monitoraggio e rilevamento | Esposizione segreti, version disclosure, rilevamento WAF/CDN |
| Protezione dati in transito | Enforcing TLS, probing protocolli deboli, certificate pinning |

In entrambi gli allegati, otto misure chiedono l'approvazione degli organi di amministrazione e direttivi: GV.RR-02, GV.PO-01, ID.RA-05, ID.RA-06, ID.RA-08, ID.IM-04, PR.AT-01 e RS.MA-01. Il registro delle delibere (`/dashboard/board-decisions`) registra ogni approvazione con la sua data e mostra, per ciascuna delle otto, l'ultima delibera in vigore.

### Scadenze operative (D.Lgs 138/2024 + Determine ACN)

Date fisse per i soggetti inseriti nell'elenco NIS nel corso del 2026 (D.Lgs 138/2024, art. 7, c. 3, lett. a):

| Scadenza | Requisito | Fonte |
|----------|-----------|-------|
| **31 dicembre 2026** | Designazione del referente CSIRT sul Portale ACN | Determinazione ACN 314287/2026, art. 7, c. 1 |
| **Dal 1° gennaio 2027** | Notifica degli incidenti significativi a CSIRT Italia, con pre-notifica entro 24 ore | Determinazione ACN 127434/2026, art. 1, c. 2; D.Lgs 138/2024, art. 25, c. 5, lett. a) |
| **31 luglio 2027** | Misure di sicurezza di base degli allegati 1 e 2 della Determinazione ACN 379907/2025 | Determinazione ACN 127434/2026, art. 1, c. 1 |

Per i soggetti inseriti nel 2025 che permangono nell'elenco restano i termini dell'art. 3 della Determinazione ACN 379907/2025: diciotto mesi per le misure di base e nove mesi per la notifica degli incidenti, dalla ricezione della comunicazione di inserimento. La piattaforma non conserva quella data, quindi non calcola questi termini.

Finestre annuali per tutti i soggetti NIS:

| Finestra | Requisito | Fonte |
|----------|-----------|-------|
| **Dal 15 aprile al 31 maggio** | Aggiornamento annuale delle informazioni, compreso l'elenco dei fornitori rilevanti NIS | Determinazione ACN 314287/2026, art. 16, c. 1 e c. 3, lett. g); art. 18 |
| **Dal 1° maggio al 30 giugno** | Elencazione e categorizzazione delle attività e dei servizi | Determinazione ACN 314287/2026, art. 20, c. 1 |

La piattaforma espone `GET /api/v1/deadlines` con i giorni rimanenti e un flag di urgenza per ogni data fissa e per la chiusura della prossima finestra annuale.

## Determinazione 314287/2026, art. 18 -- Fornitori rilevanti NIS

L'art. 18 della Determinazione ACN 314287/2026, che dal 25 ottobre 2026 ha sostituito la Determinazione 127437/2026, chiede ai soggetti NIS di elencare i fornitori rilevanti NIS durante l'aggiornamento annuale delle informazioni.

### Stato: Implementato

Il modulo Vendor Risk Management è attivo con le seguenti funzionalità:

- Inventario fornitori con classificazione criticità (1-4)
- Punteggio di valutazione sicurezza (0-100)
- Tracciamento contratti (SLA, diritti di audit, clausole di sicurezza)
- Posizione geografica e livello di accesso ai dati
- Tracciamento certificazioni (ISO 27001, SOC2, CSA STAR)
- Flag di fornitore rilevante NIS per l'elenco ACN (Determinazione ACN 314287/2026, art. 18)
- I campi dell'art. 18: codice fiscale, Paese della sede legale, codici CPV, criterio di rilevanza
- Esportazione JSON compatibile ACN: `GET /api/v1/acn-export/art18`

> **Stato dello schema.** La risposta esportata presenta il tag `"schema_version": "1.1"`. L'art. 18, c. 1 della Determinazione ACN 314287/2026 chiede, per ogni fornitore rilevante NIS, a) la denominazione, b) il codice fiscale, c) il Paese della sede legale, d) i codici CPV delle forniture ed e) il criterio di rilevanza utilizzato. L'export li riporta tutti e cinque (`nome_fornitore`, `codice_fiscale`, `paese_sede_legale`, `codici_cpv`, `criterio_rilevanza`), elenca per ogni fornitore quelli ancora vuoti in `campi_art18_mancanti` e conta i fornitori incompleti in `summary.incomplete_for_art18`. Il formato è proprio di questa piattaforma: l'elenco si trasmette con l'aggiornamento annuale delle informazioni sul Portale ACN (art. 16 e art. 18). Il modello di categorizzazione delle attività e dei servizi (Determinazione ACN 155238/2026) è un obbligo distinto, non coperto da questo export.
>
> - I codici CPV sono controllati nella forma del Regolamento (CE) n. 213/2008, allegato I, punto 2: otto cifre, un trattino e la cifra di controllo (`XXXXXXXX-Y`). Il regolamento non dice come si calcola la cifra di controllo, quindi il suo valore non viene verificato.
> - I due criteri di rilevanza sono quelli definiti all'art. 1, c. 1, lett. nn): fornitura ICT (allegato I, punti 8 e 9, del D.Lgs 138/2024) e fornitura non fungibile. L'art. 18, c. 1, lett. e) rinvia alla lett. ll), che nel testo pubblicato definisce i nomi di dominio.
> - Il Paese è un codice ISO 3166-1 di due lettere.

La checklist di governance include anche 2 elementi per la policy supply chain Art. 21(2)(d) (G-13, G-14).

## Business Impact Analysis (BIA)

### Stato: Implementato

Il modulo BIA è attivo. L'integrazione con il template ufficiale ACN verrà aggiunta alla sua pubblicazione.

- Inventario processi aziendali con livelli di criticità (1-4)
- RTO/RPO/MTPD per processo
- Punteggio d'impatto su 5 dimensioni
- Mappatura dipendenze asset e fornitori
- Rilevamento gap BCP/DRP
- Classificazione servizi ACN (essenziale/importante)
- Esportazione JSON compatibile ACN: `GET /api/v1/acn-export/bia`

## Segnalazione incidenti -- Art. 23 CSIRT

La piattaforma supporta la raccolta strutturata di informazioni per le notifiche al CSIRT Italia:

| Fase notifica | Scadenza | Supporto piattaforma |
|-------------------|---------|-----------------|
| Early Warning | Entro 24 ore | Il "Red Button" genera payload da 3 campi + inventario asset |
| Notifica Incidente | Entro 72 ore | Report strutturato con tassonomia UE, IOC, timeline |
| Report Finale | Entro 1 mese | Dati aggregati, valutazione impatto, lesson learned |

La piattaforma genera report strutturati compatibili con i requisiti di notifica ACN, semplificando la raccolta delle prove entro le scadenze previste dalla legge.

> **Nota:** La piattaforma non si interfaccia direttamente con il portale ACN. Genera dati strutturati che l'incaricato alle notifiche può inserire manualmente o attraverso i canali ufficiali ACN.

## Separazione NIS2 e GDPR

La piattaforma distingue nettamente tra i controlli NIS2 e i controlli GDPR/ePrivacy:

| Ambito | Controlli | Normativa |
|-------|--------|-----------|
| **NIS2 / D.Lgs 138/2024** | Sicurezza TLS, DNS, esposizione porte, salute certificati, segnalazione incidenti, checklist di governance | Direttiva (UE) 2022/2555 |
| **Privacy UE / Postura GDPR** | P.IVA, privacy policy, cookie banner | GDPR, Direttiva ePrivacy |

I due ambiti sono separati nell'interfaccia e nei report per evitare confusione normativa.

## Informazioni sul modulo

Questo modulo è un **ponte open-source** per agevolare la conformità NIS2 degli enti italiani. Non sostituisce i portali e i template ufficiali ACN, ma semplifica la raccolta, la verifica e l'esportazione dei dati richiesti per la conformità normativa.

Per supporto nell'implementazione o licenze commerciali: [fabrizio.salmi@gmail.com](mailto:fabrizio.salmi@gmail.com)
