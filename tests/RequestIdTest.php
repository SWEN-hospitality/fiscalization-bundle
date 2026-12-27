<?php

use Nticaric\Fiskalizacija\Generators\NapojnicaZahtjev;
use Nticaric\Fiskalizacija\Generators\ProvjeraZahtjev;
use Nticaric\Fiskalizacija\Generators\RacunZahtjev;
use PHPUnit\Framework\TestCase;

class RequestIdTest extends TestCase
{
    public static function requestProvider(): array
    {
        return [
            'RacunZahtjev'     => [RacunZahtjev::class],
            'ProvjeraZahtjev'  => [ProvjeraZahtjev::class],
            'NapojnicaZahtjev' => [NapojnicaZahtjev::class]
        ];
    }

    /**
     * The signature references the request by Id; without it the service answers s004.
     *
     * @dataProvider requestProvider
     */
    public function testRequestHasUniqueId(string $class)
    {
        $id = (new $class())->getId();

        $this->assertNotEmpty($id);
        $this->assertNotSame($id, (new $class())->getId());
    }
}
