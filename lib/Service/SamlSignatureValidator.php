<?php
declare(strict_types=1);

namespace OCA\DkMunicipalOrganisation\Service;

use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

/**
 * Verifies that SAML messages really come from the IdP.
 *
 * Encryption proves nothing about the sender: anybody who has the public SP
 * certificate can encrypt an assertion. Only the IdP's signature does.
 */
class SamlSignatureValidator {
	private const NS_DS = 'http://www.w3.org/2000/09/xmldsig#';
	private const NS_SAML = 'urn:oasis:names:tc:SAML:2.0:assertion';
	private const NS_SAMLP = 'urn:oasis:names:tc:SAML:2.0:protocol';
	private const ENVELOPED = 'http://www.w3.org/2000/09/xmldsig#enveloped-signature';

	private const SIGNATURE_ALGORITHMS = [
		XMLSecurityKey::RSA_SHA256,
		XMLSecurityKey::RSA_SHA384,
		XMLSecurityKey::RSA_SHA512,
	];
	private const DIGEST_ALGORITHMS = [
		XMLSecurityDSig::SHA256,
		XMLSecurityDSig::SHA384,
		XMLSecurityDSig::SHA512,
	];
	private const CLOCK_SKEW = 180;

	public function isAssertionSigned(string $xml): bool {
		return count($this->signaturesOf($this->load($xml, self::NS_SAML, 'Assertion'))) > 0;
	}

	/**
	 * @param string[] $certificates trusted IdP signing certificates
	 * @return string the signed XML; read data only from this, never from the input
	 */
	public function verifyAssertion(string $xml, array $certificates): string {
		return $this->verify($this->load($xml, self::NS_SAML, 'Assertion'), $certificates);
	}

	/**
	 * @param string[] $certificates trusted IdP signing certificates
	 * @return string the signed XML; read data only from this, never from the input
	 */
	public function verifyResponse(string $xml, array $certificates): string {
		return $this->verify($this->load($xml, self::NS_SAMLP, 'Response'), $certificates);
	}

	/**
	 * Checks that a verified assertion was issued by our IdP, for this
	 * installation, and is still valid.
	 */
	public function checkConditions(string $verifiedXml, string $idpEntityId, string $spEntityId, string $acsUrl, ?int $now = null): void {
		$now ??= time();
		$assertion = $this->load($verifiedXml, self::NS_SAML, 'Assertion');
		$xpath = new \DOMXPath($assertion->ownerDocument);
		$xpath->registerNamespace('saml', self::NS_SAML);

		$issuer = trim($xpath->evaluate('string(saml:Issuer)', $assertion));
		if ($idpEntityId === '' || $issuer !== $idpEntityId) {
			throw new \RuntimeException("SAML assertion has wrong issuer: '$issuer', expected '$idpEntityId'");
		}

		$conditions = $xpath->query('saml:Conditions', $assertion);
		if ($conditions->length !== 1) {
			throw new \RuntimeException('SAML assertion must have exactly one Conditions element');
		}
		$this->checkTime($conditions->item(0), $now);

		$restrictions = $xpath->query('saml:AudienceRestriction', $conditions->item(0));
		if ($restrictions->length === 0) {
			throw new \RuntimeException('SAML assertion has no AudienceRestriction');
		}
		foreach ($restrictions as $restriction) {
			$audiences = [];
			foreach ($xpath->query('saml:Audience', $restriction) as $audience) {
				$audiences[] = trim($audience->textContent);
			}
			if (!in_array($spEntityId, $audiences, true)) {
				throw new \RuntimeException("SAML assertion is for another audience: '" . implode("', '", $audiences) . "', expected '$spEntityId'");
			}
		}

		$reason = 'no bearer SubjectConfirmationData';
		$path = 'saml:Subject/saml:SubjectConfirmation[@Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"]/saml:SubjectConfirmationData';
		foreach ($xpath->query($path, $assertion) as $data) {
			if (!$data->hasAttribute('NotOnOrAfter')) {
				$reason = 'NotOnOrAfter is missing';
				continue;
			}
			if ($data->getAttribute('Recipient') !== $acsUrl) {
				$reason = "wrong recipient: '" . $data->getAttribute('Recipient') . "', expected '$acsUrl'";
				continue;
			}
			try {
				$this->checkTime($data, $now);
				return;
			} catch (\RuntimeException $e) {
				$reason = $e->getMessage();
			}
		}
		throw new \RuntimeException('SAML subject confirmation failed: ' . $reason);
	}

	private function verify(\DOMElement $root, array $certificates): string {
		$certificates = array_filter($certificates);
		if ($certificates === []) {
			throw new \RuntimeException('No IdP signing certificate available');
		}

		$signatures = $this->signaturesOf($root);
		if (count($signatures) !== 1) {
			throw new \RuntimeException("SAML {$root->localName} must have exactly one signature, found " . count($signatures));
		}
		$signature = $signatures[0];

		$xpath = new \DOMXPath($root->ownerDocument);
		$xpath->registerNamespace('ds', self::NS_DS);

		// The signature must cover exactly this element, so nothing unsigned can be mixed in
		$id = $root->getAttribute('ID');
		$references = $xpath->query('ds:SignedInfo/ds:Reference', $signature);
		if ($xpath->query('ds:SignedInfo', $signature)->length !== 1 || $references->length !== 1
			|| $id === '' || $references->item(0)->getAttribute('URI') !== '#' . $id) {
			throw new \RuntimeException("SAML signature does not cover the {$root->localName}");
		}
		$ids = [];
		foreach ($xpath->query('//@ID | //@Id') as $attribute) {
			$ids[] = $attribute->value;
		}
		if (count(array_keys($ids, $id, true)) !== 1) {
			throw new \RuntimeException('SAML message contains duplicate IDs');
		}

		$digest = $xpath->evaluate('string(ds:DigestMethod/@Algorithm)', $references->item(0));
		if (!in_array($digest, self::DIGEST_ALGORITHMS, true)) {
			throw new \RuntimeException('Digest algorithm not allowed: ' . $digest);
		}
		foreach ($xpath->query('ds:Transforms/ds:Transform', $references->item(0)) as $transform) {
			$algorithm = $transform->getAttribute('Algorithm');
			if (!in_array($algorithm, [self::ENVELOPED, XMLSecurityDSig::EXC_C14N, XMLSecurityDSig::EXC_C14N_COMMENTS], true)) {
				throw new \RuntimeException('Signature transform not allowed: ' . $algorithm);
			}
		}

		$dsig = new XMLSecurityDSig();
		$dsig->idKeys = ['ID'];
		$dsig->sigNode = $signature;
		$key = $dsig->locateKey();
		if (!$key || !in_array($key->type, self::SIGNATURE_ALGORITHMS, true)) {
			throw new \RuntimeException('Signature algorithm not allowed: ' . ($key ? $key->type : 'unknown'));
		}
		$dsig->canonicalizeSignedInfo();

		// Only certificates from the IdP metadata count, never the one in the message
		$valid = false;
		foreach ($certificates as $certificate) {
			$key->loadKey(Certificate::formatAsPem($certificate, 'CERTIFICATE'), false, true);
			if ($dsig->verify($key) === 1) {
				$valid = true;
				break;
			}
		}
		if (!$valid) {
			throw new \RuntimeException("SAML {$root->localName} signature is not from the IdP");
		}

		// Checks the digest; also removes the Signature element from the document
		try {
			$dsig->validateReference();
		} catch (\Exception $e) {
			throw new \RuntimeException("SAML {$root->localName} was changed after signing", 0, $e);
		}
		$nodes = $dsig->getValidatedNodes();
		if (!isset($nodes[$id]) || !$nodes[$id]->isSameNode($root)) {
			throw new \RuntimeException("SAML signature does not cover the {$root->localName}");
		}

		return $root->ownerDocument->saveXML($root);
	}

	private function load(string $xml, string $namespace, string $name): \DOMElement {
		$doc = new \DOMDocument();
		if ($xml === '' || !@$doc->loadXML($xml, LIBXML_NONET)) {
			throw new \RuntimeException("SAML $name is not valid XML");
		}
		if ($doc->doctype !== null) {
			throw new \RuntimeException('DOCTYPE is not allowed in SAML messages');
		}
		$root = $doc->documentElement;
		if ($root->namespaceURI !== $namespace || $root->localName !== $name) {
			throw new \RuntimeException("Expected a SAML $name, got {$root->localName}");
		}
		return $root;
	}

	/** @return \DOMElement[] */
	private function signaturesOf(\DOMElement $root): array {
		$signatures = [];
		foreach ($root->childNodes as $child) {
			if ($child instanceof \DOMElement && $child->namespaceURI === self::NS_DS && $child->localName === 'Signature') {
				$signatures[] = $child;
			}
		}
		return $signatures;
	}

	private function checkTime(\DOMElement $element, int $now): void {
		$notBefore = $element->getAttribute('NotBefore');
		if ($notBefore !== '' && $this->timestamp($notBefore) > $now + self::CLOCK_SKEW) {
			throw new \RuntimeException("SAML assertion is not valid until $notBefore; check the server clock");
		}
		$notOnOrAfter = $element->getAttribute('NotOnOrAfter');
		if ($notOnOrAfter !== '' && $this->timestamp($notOnOrAfter) <= $now - self::CLOCK_SKEW) {
			throw new \RuntimeException("SAML assertion expired at $notOnOrAfter");
		}
	}

	private function timestamp(string $value): int {
		$timestamp = strtotime($value);
		if ($timestamp === false) {
			throw new \RuntimeException("Invalid time in SAML assertion: $value");
		}
		return $timestamp;
	}
}
