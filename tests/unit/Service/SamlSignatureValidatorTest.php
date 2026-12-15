<?php

declare(strict_types=1);

namespace Service;

use OCA\DkMunicipalOrganisation\Service\SamlSignatureValidator;
use PHPUnit\Framework\TestCase;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

final class SamlSignatureValidatorTest extends TestCase {
	private const IDP = 'https://idp.example/runtime';
	private const SP = 'https://nc.example/saml/metadata';
	private const ACS = 'https://nc.example/saml/acs';
	private static array $idp;
	private static array $attacker;
	private SamlSignatureValidator $validator;

	public static function setUpBeforeClass(): void {
		self::$idp = self::keyPair();
		self::$attacker = self::keyPair();
	}

	protected function setUp(): void {
		$this->validator = new SamlSignatureValidator();
	}

	private static function keyPair(): array {
		$key = openssl_pkey_new(['private_key_bits' => 2048]);
		$cert = openssl_csr_sign(openssl_csr_new(['CN' => 'test'], $key), null, $key, 10);
		openssl_pkey_export($key, $keyPem);
		openssl_x509_export($cert, $certPem);
		return ['key' => $keyPem, 'cert' => $certPem];
	}

	private function assertion(array $o = []): string {
		$o += ['issuer' => self::IDP, 'audience' => self::SP, 'recipient' => self::ACS, 'from' => -60, 'to' => 300];
		$t = fn (int $s): string => gmdate('Y-m-d\TH:i:s\Z', time() + $s);
		return '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a1" Version="2.0"><saml:Issuer>' . $o['issuer'] . '</saml:Issuer>'
			. '<saml:Subject><saml:NameID>CN=Alice,Serial=1</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
			. '<saml:SubjectConfirmationData NotOnOrAfter="' . $t($o['to']) . '" Recipient="' . $o['recipient'] . '"/></saml:SubjectConfirmation></saml:Subject>'
			. '<saml:Conditions NotBefore="' . $t($o['from']) . '" NotOnOrAfter="' . $t($o['to']) . '"><saml:AudienceRestriction><saml:Audience>'
			. $o['audience'] . '</saml:Audience></saml:AudienceRestriction></saml:Conditions></saml:Assertion>';
	}

	private function sign(string $xml, array $pair, string $algorithm = XMLSecurityKey::RSA_SHA256): string {
		$doc = new \DOMDocument();
		$doc->loadXML($xml);
		$root = $doc->documentElement;
		$dsig = new XMLSecurityDSig();
		$dsig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
		$dsig->addReference($root, XMLSecurityDSig::SHA256,
			['http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N],
			['id_name' => 'ID', 'overwrite' => false]);
		$key = new XMLSecurityKey($algorithm, ['type' => 'private']);
		$key->loadKey($pair['key']);
		$dsig->sign($key);
		$dsig->add509Cert($pair['cert']);
		$dsig->insertSignature($root, $root->firstChild->nextSibling);
		return $doc->saveXML($root);
	}

	private function check(string $xml): void {
		$this->validator->checkConditions($xml, self::IDP, self::SP, self::ACS);
	}

	public function testAcceptsAssertionFromIdp(): void {
		$signed = $this->sign($this->assertion(), self::$idp);
		$this->assertTrue($this->validator->isAssertionSigned($signed));
		// Also while the IdP is changing certificate
		$verified = $this->validator->verifyAssertion($signed, [self::$attacker['cert'], self::$idp['cert']]);
		$this->check($verified);
		$this->assertStringContainsString('CN=Alice', $verified);
		$this->assertStringNotContainsString('Signature', $verified);
	}

	public function testAcceptsCertificateWithoutPemHeaders(): void {
		$cert = preg_replace('/-----[^-]+-----|\s/', '', self::$idp['cert']);
		$this->assertNotSame('', $this->validator->verifyAssertion($this->sign($this->assertion(), self::$idp), [$cert]));
	}

	public function testAcceptsSignedResponse(): void {
		$xml = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r1"><x/><y/></samlp:Response>';
		$this->assertStringContainsString('<y/>', $this->validator->verifyResponse($this->sign($xml, self::$idp), [self::$idp['cert']]));
	}

	public static function forgeries(): array {
		return [
			'unsigned' => ['unsigned', 'exactly one signature'],
			'signed by someone else' => ['attacker', 'not from the IdP'],
			'changed after signing' => ['changed', 'changed after signing'],
			'signed assertion wrapped in a forged one' => ['wrapped', 'does not cover'],
			'same ID used twice' => ['duplicate', 'duplicate IDs'],
			'SHA-1 signature' => ['sha1', 'algorithm not allowed'],
			'doctype' => ['doctype', 'DOCTYPE'],
		];
	}

	/** @dataProvider forgeries */
	#[\PHPUnit\Framework\Attributes\DataProvider('forgeries')]
	public function testRejectsForgery(string $kind, string $message): void {
		$signed = $this->sign($this->assertion(), self::$idp);
		preg_match('~<ds:Signature.*</ds:Signature>~s', $signed, $m);
		$xml = match ($kind) {
			'unsigned' => $this->assertion(),
			'attacker' => $this->sign($this->assertion(), self::$attacker),
			'changed' => str_replace('CN=Alice', 'CN=Admin', $signed),
			'wrapped' => str_replace(['ID="_a1"', '</saml:Issuer>'], ['ID="_evil"', '</saml:Issuer>' . $m[0]], $this->assertion()),
			'duplicate' => str_replace('</saml:Assertion>', '<saml:Advice ID="_a1"/></saml:Assertion>', $signed),
			'sha1' => $this->sign($this->assertion(), self::$idp, XMLSecurityKey::RSA_SHA1),
			'doctype' => '<!DOCTYPE x>' . $signed,
		};
		$this->expectException(\RuntimeException::class);
		$this->expectExceptionMessage($message);
		$this->validator->verifyAssertion($xml, [self::$idp['cert']]);
	}

	public function testDataHiddenInsideSignatureIsNotReturned(): void {
		$signed = str_replace('</ds:Signature>', '<ds:Object><saml:NameID>CN=Admin</saml:NameID></ds:Object></ds:Signature>',
			$this->sign($this->assertion(), self::$idp), $count);
		$this->assertSame(1, $count);
		$this->assertStringNotContainsString('CN=Admin', $this->validator->verifyAssertion($signed, [self::$idp['cert']]));
	}

	public function testRejectsWhenNoCertificateIsKnown(): void {
		$this->expectExceptionMessage('No IdP signing certificate');
		$this->validator->verifyAssertion($this->sign($this->assertion(), self::$idp), ['']);
	}

	public static function wrongConditions(): array {
		return [
			[['issuer' => 'https://other'], 'wrong issuer'],
			[['audience' => 'https://other'], 'another audience'],
			[['recipient' => 'https://other'], 'wrong recipient'],
			[['from' => -900, 'to' => -600], 'expired'],
			[['from' => 600, 'to' => 900], 'not valid until'],
		];
	}

	/** @dataProvider wrongConditions */
	#[\PHPUnit\Framework\Attributes\DataProvider('wrongConditions')]
	public function testRejectsWrongConditions(array $options, string $message): void {
		$this->expectException(\RuntimeException::class);
		$this->expectExceptionMessage($message);
		$this->check($this->assertion($options));
	}
}
