# Browser Guard Firewall

Windows-Anwendung für PIN-geschützte Netzwerkfreigaben ausgewählter Browser, ohne Store. Version 1.2.0 ergänzt die Freigabe bis zur nächsten Windows-Sperre und eine Update-Prüfung über öffentliche GitHub Releases.

## Bedienung

`BrowserGuard-Installation.exe` als Administrator ausführen. Die Windows-Oberfläche dient zur Ersteinrichtung, Browserauswahl und PIN-Freigabe. Die lokale Browser-PIN-Seite ist zusätzlich über die Anwendung oder die Startmenü-Verknüpfung erreichbar.

Freigaben sind für 5, 15, 30 oder 60 Minuten oder bis zur nächsten Windows-Sperre möglich. Sperren, Abmelden, Sitzungstrennung, Standby und Dienstneustart widerrufen die Freigabe. Nach dem Entsperren ist die PIN erneut erforderlich.

Die Firewall ersetzt gesperrte HTTPS-Seiten nicht automatisch durch eine PIN-Seite. Der Schutz gilt für die ausgewählten Programmpfade. Lokale Administratoren können Dienst und Regeln ändern. Weitere Grenzen und der tatsächliche Prüfstand stehen in `ANLEITUNG.txt` und `PRUEFBERICHT.txt`.

## Windows-Build und Tests

Benötigt Windows x64 und .NET Framework 4.8. Keine zusätzlichen Build-Pakete notwendig.

```powershell
./Build.ps1 -Destination ./dist
./Test.ps1
```

`Build.ps1` erzeugt fehlende Icons mit `GenerateIcon.ps1` und stellt die Bilder für die lokale Browser-PIN-Seite bereit. Die Symbole werden aus Textquellcode gezeichnet; binäre Icon-Dateien müssen nicht ins Repository eingecheckt werden.

Die Standardtests verwenden simulierte Firewall- und Sitzungszustände. Sie sperren weder den PC noch Browser. Ein optionaler `./Test.ps1 -LiveFirewall` benötigt erhöhte Administratorrechte und verwendet ausschließlich ein separates Prüfprogramm.

## GitHub-Updates

Öffentliches Repository: [DerSchonWieder303/BrowserGuard](https://github.com/DerSchonWieder303/BrowserGuard). Die Quelle kann in der App unter **GitHub-Updates** durch einen Administrator geändert werden. Standardbenutzer dürfen prüfen und mit Windows-Administratorfreigabe den fest installierten Update-Helfer starten. Ein Update wird erst angeboten, wenn dort ein neueres stabiles Release mit Installer veröffentlicht ist.

Der Helfer lädt und prüft das neueste stabile Release im geschützten ProgramData-Ordner. Er akzeptiert ausschließlich den Installer desselben Repositories und Releases, prüft SHA-256 und öffnet anschließend die Einrichtung. Eine Prüfsumme über GitHub ersetzt keine unabhängige Herausgebersignatur. Die EXE-Dateien sind bislang nicht digital signiert.

Ein Release enthält mindestens `BrowserGuard-Installation.exe` und `SHA256.txt`. GitHubs SHA-256-Asset-Digest wird bevorzugt; fehlt er, wird die Prüfsummendatei desselben Releases verwendet. Vorabversionen und Downgrades werden nicht angeboten.

## Release veröffentlichen

Die Workflow-Datei **Windows release** erzeugt zunächst die Icons, führt die Tests aus und baut anschließend auf einem GitHub-Windows-Runner. Sie lässt sich im Repository unter **Actions → Windows release → Run workflow** manuell starten. Wähle den Branch mit dem gewünschten Quellstand. Der Workflow liest die Version aus `ProductInfo.cs`, veröffentlicht beispielsweise `v1.2.0` und erstellt den zugehörigen Tag am ausgewählten Commit automatisch. Ein vorhandener gleichnamiger Release wird nicht überschrieben.

Alternativ startet ein gepushter Tag `v<Version>` den Workflow. In diesem Fall muss der Tag bereits existieren und exakt mit `ProductInfo.cs` übereinstimmen:

```text
git tag v1.2.0
git push origin v1.2.0
```

Vor einem weiteren Release müssen `ProductInfo.cs`, Versionsattribute, `README.md`, Anleitung und Release-Hinweise aktualisiert werden. GitHub Actions verwendet den eingebauten, auf das Repository begrenzten Token; es wird kein persönlicher Zugangsschlüssel in der App gespeichert.
