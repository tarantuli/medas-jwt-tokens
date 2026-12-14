<?php

declare(strict_types=1);

use Medas\Core\Environment;
use Medas\JwtTokens\JwtTokensPackage;
use Medas\ObjectInstantiator\ObjectInstantiator;
use Medas\ServiceManager\{ServiceConfigBuilder, ServiceManager};

chdir(__DIR__);

new ServiceManager(function (): ServiceConfigBuilder {
    $config = new ServiceConfigBuilder(ObjectInstantiator::class, environment: Environment::Test);

    $config->addPackage(JwtTokensPackage::instance());

    return $config;
});
