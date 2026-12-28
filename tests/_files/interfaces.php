<?php

/**
 * Stand in for the interfaces of appserver-io/appserver, which depends on this package itself.
 */

namespace AppserverIo\Appserver\Core\Api\Node;

use AppserverIo\Psr\Auth\LoginConfigurationInterface;

interface AuthenticatorNodeInterface
{
}

interface LoginConfigNodeInterface extends LoginConfigurationInterface
{
    public function getDefaultAuthenticator();
}
