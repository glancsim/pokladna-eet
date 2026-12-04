/*
 * eet.js – jádro komunikace s EET 2.0 (rozhraní v4.1)
 *
 * Sestaví datovou zprávu evidované tržby, podepíše ji (WS-Security,
 * XML Signature, exc-c14n, RSA-SHA256) a odešle ji. Běží v prohlížeči
 * i v Node (>= 20) – používá jen WebCrypto a fetch.
 *
 * Kanonizace: zprávu skládáme sami, takže tělo <soapenv:Body> i <ds:SignedInfo>
 * píšeme rovnou v kanonickém tvaru Exclusive C14N (seřazené atributy, deklarace
 * jmenných prostorů tam, kde je exc-c14n vyrenderuje, prázdné elementy jako
 * <a></a>). Podepsané bajty jsou proto přesně ty, které jsou ve zprávě.
 * Hodnoty položek povoluje specifikace jen v ASCII bez &, <, ", takže
 * escapování neřešíme – vstupy ale validujeme regulárními výrazy z XSD.
 */
(function (root) {
  'use strict';

  const ENDPOINTS = {
    playground: 'https://pg.trzbyeet.gov.cz/eet/services/EETServiceSOAP/v4',
    produkce: 'https://trzbyeet.gov.cz/eet/services/EETServiceSOAP/v4',
  };
  const SOAP_ACTION = 'http://fs.gov.cz/eet/OdeslaniTrzby';

  const NS = {
    soapenv: 'http://schemas.xmlsoap.org/soap/envelope/',
    v4: 'http://fs.gov.cz/eet/schema/v4',
    wsse: 'http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd',
    wsu: 'http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd',
    ds: 'http://www.w3.org/2000/09/xmldsig#',
  };

  // Masky z EETXMLSchema.xsd (v4)
  const RE = {
    uuid: /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$/,
    dateTime: /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(Z|[+\-]\d\d:\d\d)$/,
    eic: /^CZ[0-9]{8,10}$/,
    idJednotky: /^[1-9][0-9]{0,8}$/,
    s20: /^[0-9a-zA-Z.,:;/#\-_ ]{1,20}$/,
    s25: /^[0-9a-zA-Z.,:;/#\-_ ]{1,25}$/,
    castka: /^((0|-?[1-9]\d{0,7})\.\d\d|-0\.(0[1-9]|[1-9]\d))$/,
  };

  const subtle = () => root.crypto.subtle;
  const enc = new TextEncoder();

  function b64(bytes) {
    bytes = new Uint8Array(bytes);
    let s = '';
    for (let i = 0; i < bytes.length; i += 0x8000) {
      s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(s);
  }
  function unb64(str) {
    const bin = atob(str.replace(/\s+/g, ''));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  /** Částka v haléřích (celé číslo) -> "1234.50" dle masky CastkaType. */
  function formatCastka(halere) {
    if (!Number.isInteger(halere)) throw new Error('Částka musí být v haléřích (celé číslo).');
    const neg = halere < 0;
    const abs = Math.abs(halere);
    const s = Math.floor(abs / 100) + '.' + String(abs % 100).padStart(2, '0');
    return neg && abs !== 0 ? '-' + s : s;
  }

  /** Datum -> "2027-01-09T04:25:28+01:00" v lokální časové zóně zařízení. */
  function formatDateTime(d) {
    const p = (n) => String(n).padStart(2, '0');
    const off = -d.getTimezoneOffset();
    const sign = off >= 0 ? '+' : '-';
    const ao = Math.abs(off);
    return (
      d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) +
      'T' + p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds()) +
      sign + p(Math.floor(ao / 60)) + ':' + p(ao % 60)
    );
  }

  function uuid4() {
    if (root.crypto.randomUUID) return root.crypto.randomUUID();
    const b = root.crypto.getRandomValues(new Uint8Array(16));
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    const h = [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
    return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
  }

  function check(name, value, re) {
    if (typeof value !== 'string' || !re.test(value)) {
      throw new Error(`Neplatná hodnota položky ${name}: "${value}"`);
    }
  }

  /** Atributy seřazené podle jména (všechny bez jmenného prostoru) – pořadí dle exc-c14n. */
  function attrs(obj) {
    return Object.keys(obj)
      .filter((k) => obj[k] !== undefined && obj[k] !== null)
      .sort()
      .map((k) => ` ${k}="${obj[k]}"`)
      .join('');
  }

  /**
   * Sestaví kanonické <soapenv:Body>.
   * t = { uuid, datOdesl, prvniZaslani, overeni, eic, idJednotky, idPokl, poradCis, datTrzby, celkTrzba }
   */
  function buildBody(t, bodyId) {
    check('uuid_zpravy', t.uuid, RE.uuid);
    check('dat_odesl', t.datOdesl, RE.dateTime);
    check('eic_popl', t.eic, RE.eic);
    check('id_jednotky', t.idJednotky, RE.idJednotky);
    check('id_pokl', t.idPokl, RE.s20);
    check('porad_cis', t.poradCis, RE.s25);
    check('dat_trzby', t.datTrzby, RE.dateTime);
    check('celk_trzba', t.celkTrzba, RE.castka);

    const hlavicka = attrs({
      dat_odesl: t.datOdesl,
      overeni: t.overeni ? 'true' : undefined,
      prvni_zaslani: t.prvniZaslani ? 'true' : 'false',
      uuid_zpravy: t.uuid,
    });
    const data = attrs({
      celk_trzba: t.celkTrzba,
      dat_trzby: t.datTrzby,
      eic_popl: t.eic,
      id_jednotky: t.idJednotky,
      id_pokl: t.idPokl,
      porad_cis: t.poradCis,
    });
    // exc-c14n: xmlns:soapenv a xmlns:wsu jsou na Body viditelně použity (prefix elementu
    // a atribut wsu:Id), xmlns:v4 se poprvé použije na Trzba. Deklarace NS se řadí podle
    // prefixu, pak atributy podle URI jmenného prostoru.
    return (
      `<soapenv:Body xmlns:soapenv="${NS.soapenv}" xmlns:wsu="${NS.wsu}" wsu:Id="${bodyId}">` +
      `<v4:Trzba xmlns:v4="${NS.v4}">` +
      `<v4:Hlavicka${hlavicka}></v4:Hlavicka>` +
      `<v4:Data${data}></v4:Data>` +
      `</v4:Trzba>` +
      `</soapenv:Body>`
    );
  }

  function buildSignedInfo(bodyId, digestB64) {
    return (
      `<ds:SignedInfo xmlns:ds="${NS.ds}">` +
      `<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod>` +
      `<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod>` +
      `<ds:Reference URI="#${bodyId}">` +
      `<ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform></ds:Transforms>` +
      `<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod>` +
      `<ds:DigestValue>${digestB64}</ds:DigestValue>` +
      `</ds:Reference>` +
      `</ds:SignedInfo>`
    );
  }

  /**
   * Podepíše a vrátí celou SOAP obálku.
   * key = CryptoKey (RSASSA-PKCS1-v1_5, SHA-256), certB64 = DER certifikátu v base64
   */
  async function buildSignedEnvelope(t, key, certB64) {
    const bodyId = 'id-' + uuid4();
    const tokenId = 'X509-' + uuid4();
    const body = buildBody(t, bodyId);
    const digest = b64(await subtle().digest('SHA-256', enc.encode(body)));
    const signedInfo = buildSignedInfo(bodyId, digest);
    const sig = b64(await subtle().sign({ name: 'RSASSA-PKCS1-v1_5' }, key, enc.encode(signedInfo)));

    return (
      `<?xml version="1.0" encoding="UTF-8"?>` +
      `<soapenv:Envelope xmlns:soapenv="${NS.soapenv}">` +
      `<soapenv:Header>` +
      `<wsse:Security xmlns:wsse="${NS.wsse}" xmlns:wsu="${NS.wsu}">` +
      `<wsse:BinarySecurityToken EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary" ValueType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3" wsu:Id="${tokenId}">${certB64}</wsse:BinarySecurityToken>` +
      `<ds:Signature xmlns:ds="${NS.ds}">` +
      signedInfo +
      `<ds:SignatureValue>${sig}</ds:SignatureValue>` +
      `<ds:KeyInfo><wsse:SecurityTokenReference><wsse:Reference URI="#${tokenId}" ValueType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3"></wsse:Reference></wsse:SecurityTokenReference></ds:KeyInfo>` +
      `</ds:Signature>` +
      `</wsse:Security>` +
      `</soapenv:Header>` +
      body +
      `</soapenv:Envelope>`
    );
  }

  function attr(xml, el, name) {
    const m = xml.match(new RegExp(`<(?:\\w+:)?${el}\\b[^>]*\\s${name}="([^"]*)"`));
    return m ? m[1] : null;
  }

  /**
   * Rozebere odpověď. Vrací:
   *  { ok:true, pok, test, datPrij, varovani:[...] }            – potvrzení
   *  { ok:false, kod, text, docasna, test, varovani:[...] }     – chyba
   * POZOR: podpis potvrzující zprávy se zde neověřuje (viz README).
   */
  function parseResponse(xml) {
    const varovani = [];
    const reV = /<(?:\w+:)?Varovani\b[^>]*kod_varov="(\d+)"[^>]*>([\s\S]*?)<\//g;
    let m;
    while ((m = reV.exec(xml))) varovani.push({ kod: +m[1], text: m[2].trim() });

    const pok = attr(xml, 'Potvrzeni', 'pok');
    if (pok) {
      return {
        ok: true,
        pok,
        test: attr(xml, 'Potvrzeni', 'test') === 'true',
        datPrij: attr(xml, 'Hlavicka', 'dat_prij'),
        varovani,
      };
    }
    const kod = attr(xml, 'Chyba', 'kod');
    if (kod !== null) {
      const t = xml.match(/<(?:\w+:)?Chyba\b[^>]*>([\s\S]*?)<\//);
      const k = parseInt(kod, 10);
      return {
        ok: false,
        kod: k,
        text: t ? t[1].trim() : '',
        docasna: k < 0, // -1 = dočasná technická chyba, poslat později
        overeniOk: k === 0, // 0 = ověřovací mód proběhl v pořádku
        test: attr(xml, 'Chyba', 'test') === 'true',
        varovani,
      };
    }
    return { ok: false, kod: null, text: 'Nesrozumitelná odpověď serveru', docasna: true, varovani };
  }

  /**
   * Odešle tržbu. Výsledek navíc obsahuje { network:true } při chybě spojení
   * (tržbu je nutné poslat znovu do 48 hodin).
   */
  async function odeslat(t, { key, certB64, prostredi = 'playground', timeoutMs = 10000 }) {
    const url = ENDPOINTS[prostredi];
    if (!url) throw new Error('Neznámé prostředí: ' + prostredi);
    const envelope = await buildSignedEnvelope(t, key, certB64);
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    let res, text;
    try {
      res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'text/xml; charset=utf-8', SOAPAction: SOAP_ACTION },
        body: envelope,
        signal: ctrl.signal,
      });
      text = await res.text();
    } catch (e) {
      return { ok: false, network: true, docasna: true, text: 'Nepodařilo se spojit se serverem EET (' + (e.name || e) + ')' };
    } finally {
      clearTimeout(timer);
    }
    const out = parseResponse(text);
    out.httpStatus = res.status;
    out.transactionId = res.headers.get('X-Global-Transaction-Id');
    return out;
  }

  // ---------- Klíč a certifikát ----------

  function pemBlocks(pem) {
    const out = {};
    const re = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;
    let m;
    while ((m = re.exec(pem))) {
      (out[m[1]] = out[m[1]] || []).push(unb64(m[2]));
    }
    return out;
  }

  /**
   * Načte PEM (výstup `openssl pkcs12 -nodes`), vrátí { key, certB64, eic, platnostDo }.
   * Klíč se importuje jako NEEXPORTOVATELNÝ – ani JavaScript ho pak nemůže přečíst.
   */
  async function importPem(pemText) {
    const b = pemBlocks(pemText);
    if (!b['PRIVATE KEY']) {
      if (b['RSA PRIVATE KEY'] || b['ENCRYPTED PRIVATE KEY']) {
        throw new Error('Klíč není ve formátu PKCS#8 bez hesla. Použijte příkaz z README (openssl pkcs12 ... -nodes).');
      }
      throw new Error('V souboru chybí soukromý klíč (-----BEGIN PRIVATE KEY-----).');
    }
    if (!b['CERTIFICATE']) throw new Error('V souboru chybí certifikát (-----BEGIN CERTIFICATE-----).');
    const key = await subtle().importKey(
      'pkcs8',
      b['PRIVATE KEY'][0],
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['sign']
    );
    // Vybrat pokladní certifikát (ten s CN = EIČ), ne certifikáty CA.
    let chosen = null;
    for (const der of b['CERTIFICATE']) {
      const info = certInfo(der);
      if (info.eic) { chosen = { der, ...info }; break; }
    }
    if (!chosen) throw new Error('Nenašel jsem pokladní certifikát s EIČ v CN.');
    return { key, certB64: b64(chosen.der), eic: chosen.eic, platnostDo: chosen.platnostDo };
  }

  /** Minimální vytažení CN=EIČ a konce platnosti z DER certifikátu. */
  function certInfo(der) {
    const s = String.fromCharCode.apply(null, der);
    // CN (OID 2.5.4.3 = 06 03 55 04 03), hodnota UTF8String/PrintableString
    let eic = null;
    let idx = -1;
    while ((idx = s.indexOf('\x06\x03\x55\x04\x03', idx + 1)) >= 0) {
      const len = s.charCodeAt(idx + 6);
      const val = s.substr(idx + 7, len);
      if (RE.eic.test(val)) eic = val;
    }
    // notAfter = druhý UTCTime (tag 0x17, délka 13) ve validity
    const times = [];
    const reT = /\x17\x0d(\d{12}Z)/g;
    let m;
    while ((m = reT.exec(s))) times.push(m[1]);
    let platnostDo = null;
    if (times.length >= 2) {
      const t = times[1];
      platnostDo = new Date(Date.UTC(2000 + +t.slice(0, 2), +t.slice(2, 4) - 1, +t.slice(4, 6), +t.slice(6, 8), +t.slice(8, 10)));
    }
    return { eic, platnostDo };
  }

  root.EET = {
    ENDPOINTS, RE, formatCastka, formatDateTime, uuid4,
    buildBody, buildSignedEnvelope, parseResponse, odeslat, importPem, b64, unb64,
  };
})(typeof window !== 'undefined' ? window : globalThis);
