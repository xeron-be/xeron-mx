package api

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

var publicText = map[string]map[string]string{
	"en": {
		"status.title":            "Mail status",
		"status.up":               "Mail is being delivered normally.",
		"status.down":             "The mail server is unreachable. Incoming mail is being held safely and will be delivered as soon as it is back.",
		"status.downSince":        "Unreachable since %s.",
		"status.unknown":          "The mail server has not been checked yet.",
		"status.held":             "Messages waiting: %d",
		"status.updated":          "Updated %s. This page refreshes every minute.",
		"em.title":                "Held mail",
		"em.for":                  "Mail held for %s while the mail server is unreachable.",
		"em.expires":              "This link is personal and expires on %s. Every message you open is logged.",
		"em.none":                 "No message is waiting for this address.",
		"em.from":                 "From",
		"em.to":                   "To",
		"em.cc":                   "Cc",
		"em.date":                 "Date",
		"em.subject":              "Subject",
		"em.attachments":          "Attachments",
		"em.back":                 "Back to the list",
		"em.fromHTML":             "Shown as plain text. The original formatting will be in your mailbox.",
		"em.truncated":            "The text is too long to show in full here.",
		"em.noText":               "This message has no text part.",
		"em.gone":                 "This link has expired or has been revoked.",
		"em.notHeld":              "This message is no longer held here: it has been delivered to your mailbox.",
		"status.allOk":            "All systems operational",
		"status.majorOutage":      "Mail server outage",
		"status.checking":         "Status not known yet",
		"status.componentPrimary": "Mail server",
		"status.componentBackup":  "Incoming mail protection",
		"status.operational":      "Operational",
		"status.outage":           "Outage",
		"status.unknownShort":     "Unknown",
		"status.daysAgo":          "%d days ago",
		"status.today":            "Today",
		"status.uptime":           "%s uptime",
		"status.noData":           "No data",
		"status.noDowntime":       "No downtime",
		"status.downtime":         "Down for %s",
		"status.history":          "Past incidents",
		"status.incident":         "Mail server unreachable",
		"status.resolved":         "Resolved after %s.",
		"status.investigating":    "Ongoing. Incoming mail is being held safely.",
		"status.noIncidents":      "No incident in the last 90 days.",
		"status.backupNote":       "Mail sent to this domain is accepted and kept safe while the server is unreachable.",
		"status.poweredBy":        "Powered by",
		"status.madeBy":           "made by",
	},
	"fr": {
		"status.title":            "État de la messagerie",
		"status.up":               "Le courrier est distribué normalement.",
		"status.down":             "Le serveur de messagerie est injoignable. Le courrier entrant est conservé en sécurité et sera distribué dès son retour.",
		"status.downSince":        "Injoignable depuis le %s.",
		"status.unknown":          "Le serveur de messagerie n'a pas encore été vérifié.",
		"status.held":             "Messages en attente : %d",
		"status.updated":          "Mis à jour le %s. Cette page se rafraîchit chaque minute.",
		"em.title":                "Courrier retenu",
		"em.for":                  "Courrier retenu pour %s pendant que le serveur de messagerie est injoignable.",
		"em.expires":              "Ce lien est personnel et expire le %s. Chaque message ouvert est journalisé.",
		"em.none":                 "Aucun message n'attend pour cette adresse.",
		"em.from":                 "De",
		"em.to":                   "À",
		"em.cc":                   "Cc",
		"em.date":                 "Date",
		"em.subject":              "Objet",
		"em.attachments":          "Pièces jointes",
		"em.back":                 "Retour à la liste",
		"em.fromHTML":             "Affiché en texte brut. La mise en forme d'origine sera dans votre boîte.",
		"em.truncated":            "Le texte est trop long pour être affiché en entier ici.",
		"em.noText":               "Ce message n'a pas de partie texte.",
		"em.gone":                 "Ce lien a expiré ou a été révoqué.",
		"em.notHeld":              "Ce message n'est plus retenu ici : il a été remis dans votre boîte.",
		"status.allOk":            "Tous les systèmes sont opérationnels",
		"status.majorOutage":      "Panne du serveur de messagerie",
		"status.checking":         "État pas encore connu",
		"status.componentPrimary": "Serveur de messagerie",
		"status.componentBackup":  "Protection du courrier entrant",
		"status.operational":      "Opérationnel",
		"status.outage":           "En panne",
		"status.unknownShort":     "Inconnu",
		"status.daysAgo":          "Il y a %d jours",
		"status.today":            "Aujourd'hui",
		"status.uptime":           "%s de disponibilité",
		"status.noData":           "Pas de données",
		"status.noDowntime":       "Aucune interruption",
		"status.downtime":         "Interruption : %s",
		"status.history":          "Historique des incidents",
		"status.incident":         "Serveur de messagerie injoignable",
		"status.resolved":         "Résolu après %s.",
		"status.investigating":    "En cours. Le courrier entrant est conservé en sécurité.",
		"status.noIncidents":      "Aucun incident ces 90 derniers jours.",
		"status.backupNote":       "Le courrier envoyé à ce domaine est accepté et conservé en sécurité tant que le serveur est injoignable.",
		"status.poweredBy":        "Propulsé par",
		"status.madeBy":           "conçu par",
	},
	"de": {
		"status.title":            "E-Mail-Status",
		"status.up":               "E-Mails werden normal zugestellt.",
		"status.down":             "Der Mailserver ist nicht erreichbar. Eingehende E-Mails werden sicher aufbewahrt und zugestellt, sobald er wieder da ist.",
		"status.downSince":        "Nicht erreichbar seit %s.",
		"status.unknown":          "Der Mailserver wurde noch nicht geprüft.",
		"status.held":             "Wartende Nachrichten: %d",
		"status.updated":          "Aktualisiert am %s. Diese Seite aktualisiert sich jede Minute.",
		"em.title":                "Zurückgehaltene E-Mails",
		"em.for":                  "Für %s zurückgehaltene E-Mails, solange der Mailserver nicht erreichbar ist.",
		"em.expires":              "Dieser Link ist persönlich und läuft am %s ab. Jede geöffnete Nachricht wird protokolliert.",
		"em.none":                 "Für diese Adresse wartet keine Nachricht.",
		"em.from":                 "Von",
		"em.to":                   "An",
		"em.cc":                   "Cc",
		"em.date":                 "Datum",
		"em.subject":              "Betreff",
		"em.attachments":          "Anhänge",
		"em.back":                 "Zurück zur Liste",
		"em.fromHTML":             "Als reiner Text angezeigt. Die ursprüngliche Formatierung finden Sie in Ihrem Postfach.",
		"em.truncated":            "Der Text ist zu lang, um hier vollständig angezeigt zu werden.",
		"em.noText":               "Diese Nachricht hat keinen Textteil.",
		"em.gone":                 "Dieser Link ist abgelaufen oder wurde widerrufen.",
		"em.notHeld":              "Diese Nachricht wird hier nicht mehr zurückgehalten: Sie wurde in Ihr Postfach zugestellt.",
		"status.allOk":            "Alle Systeme betriebsbereit",
		"status.majorOutage":      "Ausfall des Mailservers",
		"status.checking":         "Status noch unbekannt",
		"status.componentPrimary": "Mailserver",
		"status.componentBackup":  "Schutz eingehender E-Mails",
		"status.operational":      "Betriebsbereit",
		"status.outage":           "Ausfall",
		"status.unknownShort":     "Unbekannt",
		"status.daysAgo":          "Vor %d Tagen",
		"status.today":            "Heute",
		"status.uptime":           "%s Verfügbarkeit",
		"status.noData":           "Keine Daten",
		"status.noDowntime":       "Keine Unterbrechung",
		"status.downtime":         "Unterbrechung: %s",
		"status.history":          "Vergangene Vorfälle",
		"status.incident":         "Mailserver nicht erreichbar",
		"status.resolved":         "Behoben nach %s.",
		"status.investigating":    "Andauernd. Eingehende E-Mails werden sicher aufbewahrt.",
		"status.noIncidents":      "Kein Vorfall in den letzten 90 Tagen.",
		"status.backupNote":       "E-Mails an diese Domain werden angenommen und sicher aufbewahrt, solange der Server nicht erreichbar ist.",
		"status.poweredBy":        "Betrieben mit",
		"status.madeBy":           "entwickelt von",
	},
	"es": {
		"status.title":            "Estado del correo",
		"status.up":               "El correo se entrega con normalidad.",
		"status.down":             "El servidor de correo no está disponible. El correo entrante se conserva de forma segura y se entregará en cuanto vuelva.",
		"status.downSince":        "No disponible desde el %s.",
		"status.unknown":          "El servidor de correo aún no se ha comprobado.",
		"status.held":             "Mensajes en espera: %d",
		"status.updated":          "Actualizado el %s. Esta página se actualiza cada minuto.",
		"em.title":                "Correo retenido",
		"em.for":                  "Correo retenido para %s mientras el servidor de correo no está disponible.",
		"em.expires":              "Este enlace es personal y caduca el %s. Cada mensaje abierto queda registrado.",
		"em.none":                 "No hay ningún mensaje esperando para esta dirección.",
		"em.from":                 "De",
		"em.to":                   "Para",
		"em.cc":                   "Cc",
		"em.date":                 "Fecha",
		"em.subject":              "Asunto",
		"em.attachments":          "Adjuntos",
		"em.back":                 "Volver a la lista",
		"em.fromHTML":             "Mostrado como texto sin formato. El formato original estará en su buzón.",
		"em.truncated":            "El texto es demasiado largo para mostrarlo completo aquí.",
		"em.noText":               "Este mensaje no tiene parte de texto.",
		"em.gone":                 "Este enlace ha caducado o ha sido revocado.",
		"em.notHeld":              "Este mensaje ya no está retenido aquí: se ha entregado en su buzón.",
		"status.allOk":            "Todos los sistemas operativos",
		"status.majorOutage":      "Caída del servidor de correo",
		"status.checking":         "Estado aún desconocido",
		"status.componentPrimary": "Servidor de correo",
		"status.componentBackup":  "Protección del correo entrante",
		"status.operational":      "Operativo",
		"status.outage":           "Caído",
		"status.unknownShort":     "Desconocido",
		"status.daysAgo":          "Hace %d días",
		"status.today":            "Hoy",
		"status.uptime":           "%s de disponibilidad",
		"status.noData":           "Sin datos",
		"status.noDowntime":       "Sin interrupciones",
		"status.downtime":         "Interrupción: %s",
		"status.history":          "Incidentes anteriores",
		"status.incident":         "Servidor de correo no disponible",
		"status.resolved":         "Resuelto tras %s.",
		"status.investigating":    "En curso. El correo entrante se conserva de forma segura.",
		"status.noIncidents":      "Ningún incidente en los últimos 90 días.",
		"status.backupNote":       "El correo enviado a este dominio se acepta y se conserva de forma segura mientras el servidor no está disponible.",
		"status.poweredBy":        "Con la tecnología de",
		"status.madeBy":           "creado por",
	},
	"nl": {
		"status.title":            "E-mailstatus",
		"status.up":               "E-mail wordt normaal afgeleverd.",
		"status.down":             "De mailserver is onbereikbaar. Inkomende e-mail wordt veilig bewaard en afgeleverd zodra hij terug is.",
		"status.downSince":        "Onbereikbaar sinds %s.",
		"status.unknown":          "De mailserver is nog niet gecontroleerd.",
		"status.held":             "Wachtende berichten: %d",
		"status.updated":          "Bijgewerkt op %s. Deze pagina wordt elke minuut vernieuwd.",
		"em.title":                "Vastgehouden e-mail",
		"em.for":                  "E-mail vastgehouden voor %s zolang de mailserver onbereikbaar is.",
		"em.expires":              "Deze link is persoonlijk en verloopt op %s. Elk geopend bericht wordt gelogd.",
		"em.none":                 "Er wacht geen bericht voor dit adres.",
		"em.from":                 "Van",
		"em.to":                   "Aan",
		"em.cc":                   "Cc",
		"em.date":                 "Datum",
		"em.subject":              "Onderwerp",
		"em.attachments":          "Bijlagen",
		"em.back":                 "Terug naar de lijst",
		"em.fromHTML":             "Weergegeven als platte tekst. De oorspronkelijke opmaak staat in uw mailbox.",
		"em.truncated":            "De tekst is te lang om hier volledig te tonen.",
		"em.noText":               "Dit bericht heeft geen tekstgedeelte.",
		"em.gone":                 "Deze link is verlopen of ingetrokken.",
		"em.notHeld":              "Dit bericht wordt hier niet meer vastgehouden: het is in uw mailbox afgeleverd.",
		"status.allOk":            "Alle systemen operationeel",
		"status.majorOutage":      "Storing van de mailserver",
		"status.checking":         "Status nog onbekend",
		"status.componentPrimary": "Mailserver",
		"status.componentBackup":  "Bescherming van inkomende e-mail",
		"status.operational":      "Operationeel",
		"status.outage":           "Storing",
		"status.unknownShort":     "Onbekend",
		"status.daysAgo":          "%d dagen geleden",
		"status.today":            "Vandaag",
		"status.uptime":           "%s beschikbaarheid",
		"status.noData":           "Geen gegevens",
		"status.noDowntime":       "Geen onderbreking",
		"status.downtime":         "Onderbreking: %s",
		"status.history":          "Eerdere incidenten",
		"status.incident":         "Mailserver onbereikbaar",
		"status.resolved":         "Opgelost na %s.",
		"status.investigating":    "Lopend. Inkomende e-mail wordt veilig bewaard.",
		"status.noIncidents":      "Geen incident in de afgelopen 90 dagen.",
		"status.backupNote":       "E-mail naar dit domein wordt aangenomen en veilig bewaard zolang de server onbereikbaar is.",
		"status.poweredBy":        "Mogelijk gemaakt door",
		"status.madeBy":           "ontwikkeld door",
	},
}

type publicLang struct {
	code string
}

func pickLanguage(r *http.Request) publicLang {
	if q := r.URL.Query().Get("lang"); publicText[q] != nil {
		return publicLang{q}
	}
	for _, part := range strings.Split(r.Header.Get("Accept-Language"), ",") {
		tag := strings.ToLower(strings.TrimSpace(strings.SplitN(part, ";", 2)[0]))
		if len(tag) >= 2 && publicText[tag[:2]] != nil {
			return publicLang{tag[:2]}
		}
	}
	return publicLang{"en"}
}

func (l publicLang) Code() string { return l.code }

func (l publicLang) T(key string, args ...any) string {
	s, ok := publicText[l.code][key]
	if !ok {
		s = publicText["en"][key]
	}
	if len(args) > 0 {
		return fmt.Sprintf(s, args...)
	}
	return s
}

func (l publicLang) When(t time.Time) string {
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

func (l publicLang) Duration(d time.Duration) string {
	d = d.Round(time.Minute)
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	switch {
	case h >= 24:
		return fmt.Sprintf("%dd %dh", h/24, h%24)
	case h > 0:
		return fmt.Sprintf("%dh %02dmin", h, m)
	default:
		return fmt.Sprintf("%dmin", m)
	}
}

const publicStyle = `
:root{color-scheme:light dark;--fg:#1d2430;--muted:#5d6878;--bg:#f6f7f9;--card:#fff;--line:#e3e6eb;--ok:#1f7a45;--bad:#b3261e;--ok-strong:#2f9e5b;--bad-strong:#c8382f;--lvl-ok:#3fb36d;--lvl-minor:#e9c43b;--lvl-partial:#f08a32;--lvl-major:#d6453b;--lvl-none:#d5dae1}
@media (prefers-color-scheme:dark){:root{--fg:#e6e9ee;--muted:#9aa4b2;--bg:#11151b;--card:#1a2029;--line:#2a323d;--ok:#5fcf8f;--bad:#ff8a80;--ok-strong:#23824a;--bad-strong:#b0322a;--lvl-ok:#3aa864;--lvl-minor:#d8b232;--lvl-partial:#e07b26;--lvl-major:#d9534a;--lvl-none:#2e3742}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:760px;margin:0 auto;padding:32px 20px}h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 8px}
.muted{color:var(--muted)}.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:18px 20px;margin-top:16px}
.state{display:flex;gap:12px;align-items:flex-start}.dot{flex:none;width:12px;height:12px;border-radius:50%;margin-top:6px}
.ok .dot{background:var(--ok)}.bad .dot{background:var(--bad)}.unknown .dot{background:var(--muted)}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:8px 6px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-weight:600;color:var(--muted);width:110px}a{color:inherit}pre{white-space:pre-wrap;word-wrap:break-word;font:14px/1.55 ui-monospace,Menlo,Consolas,monospace;margin:0}
footer{margin-top:28px;font-size:13px}`
