# Browser Guard Firewall

PIN-geschützte Netzwerkfreigabe ausgewählter Windows-Browser, ohne Store. Version **1.4.0** verbessert die GitHub-Updates: eigene Browser-Guard-Anwendungen automatisch schließen, Dateien austauschen, Dienst wieder starten und die Oberfläche bei Bedarf erneut öffnen. Edge und Chrome können geöffnet bleiben.

## Installation

Den [aktuellen Installer](https://github.com/DerSchonWieder303/BrowserGuard/releases/latest/download/BrowserGuard-Installation.exe) als Administrator starten und **Installieren / aktualisieren** wählen. Bestehende PIN und Browserauswahl bleiben erhalten. Die Einrichtung schließt laufende Browser-Guard-Fenster, den lokalen PIN-Helfer und alte Update-Helfer selbst. Der Dienst wird kontrolliert über Windows beendet und gestartet.

Für die automatische PIN-Seite in Edge/Chrome einmal die Erweiterung laden: auf `edge://extensions` bzw. `chrome://extensions` den Entwicklermodus einschalten, **Entpackte Erweiterung laden** wählen und `C:\Program Files\BrowserGuard Firewall\extension` auswählen. Anleitung: [ERWEITERUNG.txt](ERWEITERUNG.txt).

## Aktualisieren ab 1.4.0

1. In Browser Guard **GitHub-Updates → Auf Updates prüfen → Update installieren** wählen.
2. Die Windows-Administratorfreigabe bestätigen. Download und SHA-256-Prüfung erfolgen vor dem Prozessabschluss.
3. Danach laufen Einrichtung, Schließen der eigenen Programme, Dateiaustausch und Dienstneustart automatisch. Die Oberfläche wird über den vorhandenen Benutzer-Desktop wieder geöffnet, wenn die Aktualisierung aus der App kam oder ein eigenes Fenster geschlossen wurde. Fehlt der Desktop-Shellzugriff, bleibt der Knopf **Oberfläche öffnen** verfügbar.

Die Browser-Anbindung wird währenddessen pausiert, damit die Erweiterung keinen neuen Helfer während des Austauschs startet. Nur Prozesse an den exakten eigenen Installationspfaden werden geschlossen; fremde gleichnamige Programme sowie Browser werden nicht beendet. Reagiert ein eigener Prozess nicht auf das normale Schließen, beendet ihn die Einrichtung nach einer kurzen Wartezeit. Kann das Ende nicht bestätigt werden, beginnt kein Dateiaustausch.

Bestehende Freigaben werden vor dem Dienststopp gesperrt. Nach dem Update ist die PIN erneut erforderlich. Bei einem Fehler versucht die Einrichtung, die vorherigen Dateien und den Dienst wiederherzustellen und die bisherige Browser-Anbindung zu reaktivieren. Ein geschütztes Installations-Lock verhindert gleichzeitige Dateiaustausche.

**Einmaliger Wechsel von 1.3.1:** Der bisherige Helfer kann noch seine alten Download-/Installationsknöpfe anzeigen. Die neue Einrichtung schließt die Prozesse bereits automatisch. Nach Installation die Erweiterung einmal auf **1.4.0** neu laden; bei weiteren Updates kann sie sich aus dem installierten Ordner selbst aktualisieren, sobald keine ursprünglichen PIN-Tabs mehr ausstehen. Eine separat entpackte Kopie muss weiterhin ersetzt werden; sie wird nicht blind neu geladen.

## Schutz und Grenzen

Freigabe für 5, 15, 30 oder 60 Minuten oder bis zur nächsten Windows-Sperre. Sperren, Abmelden, Sitzungstrennung, Standby und Dienstneustart widerrufen Freigaben. Ohne Erweiterung bleibt die manuelle PIN-Seite über App oder Startmenü erreichbar. Die Firewall setzt die Sperre unabhängig von der Erweiterung durch.

Geschützt sind ausgewählte EXE-Pfade. Bereits gespeicherte/offline verfügbare Webseiten können sichtbar bleiben; lokale Administratoren können Dienst und Regeln ändern. PIN und gewünschte Tabadressen werden lokal verarbeitet. Tabadressen und Portal-Tokens werden nicht an GitHub gesendet und nicht im dauerhaften Erweiterungsspeicher gespeichert. Dieser enthält für das begrenzte Neuladen nur eine Versionsnummer. Die EXE-Dateien sind noch nicht digital signiert.

## Bauen, testen und veröffentlichen

Windows 10/11 x64, .NET Framework 4.8, PowerShell, für Erweiterungstests Node.js 18+.

```powershell
./GenerateIcon.ps1
./GenerateExtensionIcons.ps1
./Test.ps1
./Build.ps1
./tests/PackageTests.ps1 -Distribution ./dist
```

Standardtests verändern keine Benutzerinstallation. Prozessabschluss wird mit privaten Testprogrammen im Testordner geprüft; für Dienst-/Firewall-/Installationsschritte bleiben echte kombinierte Administratorprüfungen gesondert nötig. Details stehen in `PRUEFBERICHT.txt`.

[GitHub Actions](https://github.com/DerSchonWieder303/BrowserGuard/actions): **Windows release → Run workflow** testet und baut den ausgewählten Branch und veröffentlicht den zur `ProductInfo.cs` passenden Tag. Ein bestehender Release wird nicht überschrieben. Alternativ startet ein gepushter `v<Versionsnummer>`-Tag den Workflow.
