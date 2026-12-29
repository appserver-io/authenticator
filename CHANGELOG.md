# Version 4.0.0

## Bugfixes

* Fix imports of the SingleSignOnAuthenticator

## Features

* Compatibility with PHP 8 (requires at least 8.2)
* Use Strng instead of String of appserver-io/lang, the name is reserved
* Pass argument lists without their keys, that PHP 8 takes for named arguments
* Switch from rhumsaa/uuid to ramsey/uuid 4
* Switch unit tests to PHPUnit 10.5

# Version 3.0.1

## Bugfixes

* Add missing use statement for ServletException in BearerAuthenticator

## Features

* None

# Version 3.0.0

## Bugfixes

* None

## Features

* Refactor SingleSignOnFormPageUtil to support custom server port for redirect URI in case of usage in a container environment

# Version 2.0.0

## Bugfixes

* None

## Features

* Minor refactoring of FormAuthenticator implementation
* Add new BearerAuthenticator implementation

# Version 1.0.4

## Bugfixes

* None

## Features

* Register user principal in servlet request after successful login

# Version 1.0.3

## Bugfixes

* Mitigate session fixation during login 

## Features

* None

# Version 1.0.2

## Bugfixes

* None

## Features

* Switch to appserver-io-psr/servlet version ~4.0

# Version 1.0.1

## Bugfixes

* Fixed invalid password sanitazion

## Features

* None

# Version 1.0.0

## Bugfixes

* None

## Features

* Initial Release
