<?php
// ruleid: xxe-unsafe-xml-parsing
$xml = simplexml_load_string($body, 'SimpleXMLElement', LIBXML_NOENT);
$doc = new DOMDocument();
// ruleid: xxe-unsafe-xml-parsing
$doc->loadXML($samlResponse, LIBXML_DTDLOAD | LIBXML_NOENT);
// ok: xxe-unsafe-xml-parsing
$doc->loadXML($samlResponse, LIBXML_NONET);
// ruleid: xxe-unsafe-xml-parsing
$feed = simplexml_load_file($url, null, LIBXML_NOCDATA | LIBXML_NOENT);
// ruleid: xxe-unsafe-xml-parsing
$el = new SimpleXMLElement($upload, LIBXML_DTDATTR);
// ruleid: xxe-unsafe-xml-parsing
$doc->load($path, LIBXML_DTDVALID);
// ruleid: xxe-unsafe-xml-parsing
libxml_disable_entity_loader(false);
$reader = new XMLReader();
// ruleid: xxe-unsafe-xml-parsing
$reader->setParserProperty(XMLReader::SUBST_ENTITIES, true);
// ruleid: xxe-unsafe-xml-parsing
$doc->substituteEntities = true;
// ruleid: xxe-unsafe-xml-parsing
$doc->resolveExternals = true;
// ok: xxe-unsafe-xml-parsing
$feed = simplexml_load_file($url, 'SimpleXMLElement', LIBXML_NOCDATA | LIBXML_NONET);
// ok: xxe-unsafe-xml-parsing
$xml = simplexml_load_string($body);
// ok: xxe-unsafe-xml-parsing
libxml_disable_entity_loader(true);
// ok: xxe-unsafe-xml-parsing
$reader->setParserProperty(XMLReader::SUBST_ENTITIES, false);
// ok: xxe-unsafe-xml-parsing
$doc->substituteEntities = false;
