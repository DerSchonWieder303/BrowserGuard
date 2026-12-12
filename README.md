# Browser Guard Firewall

PIN-geschützte Netzwerkfreigabe ausgewählter Windows-Browser, ohne Store. Version **1.3.1** ergänzt eine Erweiterung für Edge und Chrome: Bei aktiver Sperre erscheint die lokale PIN-Seite im Tab, nach der Freigabe kehrt der Tab zur gewünschten Webseite zurück.

Version 1.3.1 behebt den Verbindungsstart nach einem Browser-Neustart. Die Erweiterung startet die Windows-Verbindung automatisch und versucht es bei vorübergehend fehlendem Dienst mit Wartezeiten erneut. Manuelles Neuladen ist nach gewöhnlichen Browser-Neustarts nicht erforderlich.

## Installation und automatische PIN-Seite

1. Den [Installer des aktuellen Releases](https://github.com/DerSchonWieder303/BrowserGuard/releases/latest/download/BrowserGuard-Installation.exe) herunterladen und als Administrator starten. Vor einem Update Browser Guard vollständig beenden und Edge/Chrome schließen oder die Erweiterung deaktivieren.
2. In der Windows-Oberfläche die sechsstellige PIN und die zu schützenden Browser einrichten. Eine vorhandene PIN und Browserauswahl bleiben beim Update erhalten.
3. In Edge `edge://extensions` oder Chrome `chrome://extensions` öffnen, **Entwicklermodus** aktivieren und **Entpackte Erweiterung laden** wählen. Den installierten Ordner `C:\Program Files\BrowserGuard Firewall\extension` auswählen. Die Erweiterung muss in jedem verwendeten Browserprofil geladen werden.
4. Im Erweiterungssymbol Verbindung und Schutzstatus prüfen. Nur die in Browser Guard ausgewählten Browser werden umgeleitet.

Die Erweiterung ist ohne Store erhältlich. Der Installer registriert die lokale Browseranbindung; die Bestätigung zum Laden der Erweiterung erfolgt einmal im Browser. Nach einem weiteren App-Update die Erweiterung auf der Erweiterungsseite neu laden. Details stehen in [ERWEITERUNG.txt](ERWEITERUNG.txt).

Ohne Erweiterung lässt sich die lokale PIN-Seite weiterhin über die Windows-Anwendung oder die Startmenü-Verknüpfung öffnen. Die Firewall ersetzt HTTPS-Seiten selbst nicht durch eine PIN-Seite.

## Freigabe und Grenzen

Freigabe für 5, 15, 30 oder 60 Minuten oder bis zur nächsten Windows-Sperre. Windows-Sperren, Abmelden, Sitzungstrennung, Standby und Dienstneustart widerrufen die Freigabe. Danach ist die PIN erneut erforderlich.

Die Windows-Firewall setzt die Sperre unabhängig von der Erweiterung durch. Deaktivieren der Erweiterung beendet nur die automatische PIN-Seite. Gespeicherte oder offline verfügbare Webseiten werden damit nicht verborgen. Geschützt werden die ausgewählten Programmpfade. Lokale Administratoren können Dienst und Regeln ändern.

Die Erweiterung verarbeitet Webadressen für die Rückkehr zum gewünschten Tab ausschließlich lokal und vorübergehend im Browser-Sitzungsspeicher. PIN-Eingabe und Prüfung bleiben auf dem PC. Es gibt keine Telemetrie. GitHub wird nur für die manuelle Update-Prüfung verwendet.

## Bauen und prüfen

Windows 10/11 x64, .NET Framework 4.8 und PowerShell. Für die Erweiterungstests zusätzlich Node.js 18 oder neuer.

```powershell
./GenerateIcon.ps1
./GenerateExtensionIcons.ps1
./Test.ps1
./Build.ps1
```

Icons werden aus lokalem Zeichencode erzeugt. Die Standardtests verändern weder Windows-Firewall noch Dienstinstallation. Der Prüfbericht benennt echte Prüfungen und offene Ende-zu-Ende-Tests. Der optionale Loopback-Test verwendet ausschließlich ein eigenes Prüfprogramm und eigene temporäre Firewallregeln.

## GitHub-Release und Updates

Repository: [DerSchonWieder303/BrowserGuard](https://github.com/DerSchonWieder303/BrowserGuard). Die App sucht nach neueren stabilen GitHub Releases und prüft den Installer anhand SHA-256. Der geschützte Update-Helfer benötigt die Windows-Administratorfreigabe. Die EXE-Dateien besitzen noch keine digitale Herausgebersignatur.

**Actions → Windows release → Run workflow** testet und baut den ausgewählten Branch und veröffentlicht den zur Version in `ProductInfo.cs` passenden Tag. Bereits vorhandene Releases werden nicht überschrieben. Alternativ startet ein gepushter `v<Versionsnummer>`-Tag den Workflow. Versionsattribute und Release-Hinweise müssen übereinstimmen.
