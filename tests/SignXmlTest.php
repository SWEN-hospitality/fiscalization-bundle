<?php

use Nticaric\Fiskalizacija\Fiskalizacija;
use Nticaric\Fiskalizacija\Generators\BrojRacunaType;
use Nticaric\Fiskalizacija\Generators\PorezType;
use Nticaric\Fiskalizacija\Generators\RacunType;
use Nticaric\Fiskalizacija\Generators\RacunZahtjev;
use Nticaric\Fiskalizacija\Generators\ZaglavljeType;
use Nticaric\Fiskalizacija\XMLSerializer;
use PHPUnit\Framework\TestCase;

/**
 * Offline: signs with a throwaway certificate and verifies the message the way the receiver does.
 */
class SignXmlTest extends TestCase
{
    private const CERTIFICATE_PASSWORD = 'secret';

    private static $certificatePath;

    public static function setUpBeforeClass(): void
    {
        $key = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA
        ]);
        $csr         = openssl_csr_new(['CN' => 'Test CA', 'O' => 'Test', 'C' => 'HR'], $key, ['digest_alg' => 'sha256']);
        $certificate = openssl_csr_sign($csr, null, $key, 1, ['digest_alg' => 'sha256'], 1234);

        self::$certificatePath = tempnam(sys_get_temp_dir(), 'fis');
        self::assertTrue(
            openssl_pkcs12_export_to_file($certificate, self::$certificatePath, $key, self::CERTIFICATE_PASSWORD)
        );
    }

    public static function tearDownAfterClass(): void
    {
        unlink(self::$certificatePath);
    }

    public function testDeclaresSha256Algorithms()
    {
        $xpath = $this->signedMessage();

        $this->assertSame(
            'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
            $xpath->evaluate('string(//ds:SignatureMethod/@Algorithm)')
        );
        $this->assertSame(
            'http://www.w3.org/2001/04/xmlenc#sha256',
            $xpath->evaluate('string(//ds:DigestMethod/@Algorithm)')
        );
    }

    public function testDigestValueIsSha256OfTheRequestWithoutSignature()
    {
        $xpath   = $this->signedMessage();
        $digest  = $xpath->evaluate('string(//ds:DigestValue)');
        $request = $xpath->query('//*[local-name()="RacunZahtjev"]')->item(0);

        $this->assertSame('#' . $request->getAttribute('Id'), $xpath->evaluate('string(//ds:Reference/@URI)'));

        $request->removeChild($xpath->query('ds:Signature', $request)->item(0));

        $this->assertSame(base64_encode(hash('sha256', $request->C14N(true), true)), $digest);
    }

    public function testSignatureValueVerifiesWithSha256()
    {
        $xpath       = $this->signedMessage();
        $signedInfo  = $xpath->query('//ds:SignedInfo')->item(0)->C14N(true);
        $signature   = base64_decode($xpath->evaluate('string(//ds:SignatureValue)'), true);
        $certificate = sprintf(
            "-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n",
            trim($xpath->evaluate('string(//ds:X509Certificate)'))
        );

        $this->assertSame(1, openssl_verify($signedInfo, $signature, $certificate, OPENSSL_ALGO_SHA256));
    }

    private function signedMessage(): DOMXPath
    {
        $bill = new RacunType();
        $bill->setOib('32314900695');
        $bill->setUSustPdv(true);
        $bill->setDatVrijeme('01.01.2027T10:00:00');
        $bill->setOznSlijed('P');
        $bill->setBrRac(new BrojRacunaType(1, 'ODV1', '1'));
        $bill->setPdv([new PorezType(25.0, 100.0, 25.0)]);
        $bill->setIznosUkupno(125.0);
        $bill->setNacinPlac('G');
        $bill->setOibOper('32314900695');
        $bill->setZastKod('e4d909c290d0fb1ca068ffaddf22cbd0');
        $bill->setNakDost(false);

        $request = new RacunZahtjev();
        $request->setRacun($bill);
        $request->setZaglavlje(new ZaglavljeType());

        $fiskalizacija = new Fiskalizacija(self::$certificatePath, self::CERTIFICATE_PASSWORD, 'TLS', true);

        $document = new DOMDocument();
        $document->loadXML($fiskalizacija->signXML((new XMLSerializer($request))->toXml()));

        $xpath = new DOMXPath($document);
        $xpath->registerNamespace('ds', 'http://www.w3.org/2000/09/xmldsig#');

        return $xpath;
    }
}
