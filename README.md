# Pokladna EET 2.0 – prototyp

Jednoduchá webová pokladna do telefonu: jedna částka → zaevidovat v EET 2.0 → vytisknout účtenku
na Bluetooth tiskárně. Nemá žádný server: všechno běží v prohlížeči telefonu a tržby posílá přímo
finanční správě (rozhraní EET je na volání z prohlížeče připravené, podporuje CORS).

**Stav: prototyp, otestovaný jen proti testovacímu prostředí Playground.**

## Soubory

| Soubor | Co dělá |
|---|---|
| `index.html` | Celá aplikace (obrazovka, ukládání, fronta, tisk, nastavení) |
| `eet.js` | Sestavení, podpis a odeslání zprávy EET (WS-Security, RSA-SHA256, exc-c14n) |
| `sw.js`, `manifest.webmanifest`, `icon.svg` | Ikona na ploše a spuštění bez internetu |
| `test/test-playground.mjs` | Test proti Playgroundu z počítače (Node 20+) |
| `test/check_c14n.py` | Nezávislá kontrola podpisu přes lxml + cryptography |

## Jak to funguje

1. Táta napíše částku a klepne na **Zaevidovat a vytisknout**.
2. Platba se **nejdřív uloží v telefonu** (IndexedDB) s pořadovým číslem `2027/00001`, …
3. Pak se podepíše a odešle. Když vyjde → ✅ a POK. Když není internet nebo server vrátí dočasnou
   chybu → ⏳, platba čeká ve frontě a odesílá se znovu každou minutu, po návratu internetu
   a při každém otevření aplikace. **Zákon dává na dodatečné odeslání 48 hodin.**
4. Vytiskne se účtenka (ESC/POS). Bez tisku se platba eviduje taky.
5. Storno: klepnout na platbu → Storno → zaeviduje se stejná záporná částka.

### Denní uzávěrka
- Při prvním otevření aplikace v daný den se **den otevře** (čas je vidět nad seznamem plateb).
- Tlačítko **Uzavřít den** ukáže souhrn a po potvrzení vytiskne uzávěrku a uloží
  `pokladna-RRRR-MM-DD-Z0001.csv` do Stažených souborů v telefonu.
- Když den uzavřený nebyl, **uzavře se automaticky** při dalším otevření aplikace (nebo do minuty
  po půlnoci, pokud zůstala otevřená). CSV se uloží stejně, jen se nic netiskne.
- Všechny uzávěrky jsou pod odkazem **Uzávěrky a CSV soubory**, kde jde každé CSV stáhnout nebo
  uzávěrku vytisknout znovu. CSV se pokaždé skládá z aktuálních dat, takže platby, které se odeslaly
  až po uzávěrce, už mají POK.
- CSV je ve formátu pro Excel (středník, UTF-8).

### Přehled tržeb
Tlačítko **📊 Přehled tržeb** na hlavní obrazovce: přepínání Den / Týden / Měsíc / Rok a šipkami
dozadu v čase. Ukazuje celkovou tržbu, počet účtenek, průměrnou účtenku, storna a počet
neodeslaných plateb. Pod tím je seznam účtenek v období. Klepnutím na účtenku jde vytisknout
znovu. Počítají se jen platby z aktuálně zvoleného prostředí, takže testovací platby se
nemíchají s ostrými.

Bannery na hlavní obrazovce upozorní, když: chybí certifikát, certifikát brzy vyprší (30 dní),
něco se nedaří odeslat přes 24 h, nebo platba skončila chybou.

## Zprovoznění

### 1. Hosting (kvůli správě na dálku)
Aplikace musí běžet přes **HTTPS** (kvůli Bluetooth a kryptografii). Nejjednodušší je GitHub Pages:
nahrát tyhle soubory do repozitáře → Settings → Pages. Každá změna, kterou pushneš, se tátovi
projeví při dalším otevření aplikace. **Certifikát ani `.pem` do repozitáře nikdy nedávej**
(`.gitignore` to hlídá).

### 2. Certifikát
V DIS+ (MOJE daně → Elektronická evidence tržeb) vygeneruj pokladní certifikát (.p12) a založ
evidenční jednotku. Pak na svém počítači převeď .p12 na .pem:

```powershell
openssl pkcs12 -legacy -in certifikat.p12 -nodes -out pokladna.pem
```

Soubor `pokladna.pem` přenes do telefonu, v aplikaci otevři ⚙️ → Nahrát certifikát, a pak ho
**smaž z telefonu i z počítače**. Klíč se v prohlížeči uloží jako neexportovatelný.
Certifikát platí 366 dní, takže obnovu si dej do kalendáře.

### 3. Nastavení v aplikaci (⚙️)
- číslo evidenční jednotky z DIS+, označení pokladny,
- hlavička účtenky (jméno, adresa, IČO), název položky,
- tiskárna, viz níže,
- **Prostředí: Playground → Produkce** až po vyzkoušení.

### 4. Tiskárna Xprinter XP-T58K
Šířka papíru 58 mm, 32 znaků. XP-T58K umí jen klasický Bluetooth, který Chrome na Androidu
neumí ovládat přímo. Proto se **ve výchozím nastavení tiskne přes aplikaci RawBT**:
1. Spárovat tiskárnu v Nastavení Androidu → Bluetooth (kód bývá `0000` nebo `1234`).
2. Nainstalovat z Google Play aplikaci *RawBT*, v ní zvolit Bluetooth → XP-T58K, ovladač ESC/POS,
   papír 58 mm.
3. V pokladně ⚙️ → Zkušební tisk. Na dotaz „Otevřít v aplikaci“ zvolit RawBT → **Vždy**.

Pro jiné tiskárny s Bluetooth Low Energy jde zvolit i „Bluetooth přímo z prohlížeče“.

Diakritika: výchozí je tisk bez háčků a čárek (funguje vždy). Pro češtinu přepni na CP852
a v případě nesmyslů zkus jiné číslo kódové stránky podle manuálu tiskárny.

## Test z počítače

```powershell
node test/test-playground.mjs cesta\k\test.pem
```

```powershell
python test/check_c14n.py test/last-envelope.xml
```

Testovací certifikáty jsou v `CAEET_Playground_2026_v1.zip` na eet.gov.cz → Pro vývojáře →
Dokumenty ke stažení (heslo je v zipu).

### Certifikát pro Playground je vestavěný
Pokladna má oficiální veřejný testovací certifikát (CZ00000019) zabudovaný v `playground-cert.js`.
Při prostředí **Playground** se použije automaticky, při **Produkci** ten nahraný ostrý. Do pokladny
se tedy nahrává jen ostrý certifikát z DIS+ a mezi prostředími jde přepínat bez přehrávání
certifikátů. Testovací certifikát platí do 14. 5. 2027. Pak stáhnout nový zip a soubor vyměnit.

## Známá omezení prototypu

- **Odesílá se jen při otevřené aplikaci.** Když telefon zůstane přes 48 h vypnutý s neodeslanými
  platbami, lhůta propadne. Banner na to upozorní po 24 h.
- **Data jsou jen v telefonu.** Když se telefon ztratí nebo se vymažou data prohlížeče, záznamy
  zmizí (u finanční správy zůstanou). Pravidelně dělej Export CSV. Vzdálená záloha zatím není.
- Podpis potvrzení ze serveru (podepsáno GFŘ) se neověřuje. Spojení chrání HTTPS, které ověřuje
  prohlížeč.
- Nastavení není chráněné heslem, jen potvrzovacím dotazem.
- iPhone neumí Web Bluetooth. Tam jde jen o evidenci, tisk ne.
