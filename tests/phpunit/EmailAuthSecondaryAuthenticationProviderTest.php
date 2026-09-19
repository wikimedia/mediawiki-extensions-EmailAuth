<?php
declare( strict_types=1 );

namespace MediaWiki\Extension\EmailAuth\Tests;

use MediaWiki\Auth\AuthenticationRequest;
use MediaWiki\Auth\AuthenticationResponse;
use MediaWiki\Auth\AuthManager;
use MediaWiki\Auth\ElevatedSecurityAuthenticationRequest;
use MediaWiki\Config\HashConfig;
use MediaWiki\Extension\EmailAuth\EmailAuthCheckUserLogger;
use MediaWiki\Extension\EmailAuth\EmailAuthSecondaryAuthenticationProvider;
use MediaWiki\MainConfigNames;
use MediaWiki\Status\Status;
use MediaWiki\User\User;
use MediaWiki\User\UserNameUtils;
use MediaWikiIntegrationTestCase;
use PHPUnit\Framework\MockObject\MockObject;
use Psr\Log\LoggerInterface;
use Wikimedia\ObjectCache\HashBagOStuff;
use Wikimedia\TestingAccessWrapper;

/**
 * @covers \MediaWiki\Extension\EmailAuth\EmailAuthSecondaryAuthenticationProvider
 * @group Database
 */
class EmailAuthSecondaryAuthenticationProviderTest extends MediaWikiIntegrationTestCase {
	/** @var EmailAuthSecondaryAuthenticationProvider|MockObject */
	protected $provider;
	/** @var AuthManager|MockObject */
	protected $manager;
	/** @var HashBagOStuff */
	protected $session;
	/** @var LoggerInterface|MockObject */
	protected $logger;

	protected function setUp(): void {
		parent::setUp();

		$this->setTemporaryHook( 'EmailAuthRequireToken', static function () {
		} );

		$services = $this->getServiceContainer();
		// Cannot use self::createHookContainer() together with self::setTemporaryHook()
		$hookContainer = $services->getHookContainer();
		$this->provider = new EmailAuthSecondaryAuthenticationProvider(
			$services->getFormatterFactory(),
			$this->createNoOpMock(
				EmailAuthCheckUserLogger::class,
				[ 'logFailedVerification', 'logSuccessfulVerification' ]
			),
			$services->getConfigFactory(),
			$hookContainer,
		);

		$this->logger = $this->getMockBuilder( LoggerInterface::class )->getMockForAbstractClass();

		$this->manager = $this->getMockBuilder( AuthManager::class )->disableOriginalConstructor()
			->getMock();
		$this->session = new HashBagOStuff();
		$this->manager->method( 'setAuthenticationSessionData' )
			->willReturnCallback( function ( $key, $value ) {
				$this->session->set( $key, $value );
			} );
		$this->manager->method( 'getAuthenticationSessionData' )
			->willReturnCallback( function ( $key, $default = null ) {
				$value = $this->session->get( $key );
				return $value === false ? $default : $value;
			} );
		$this->provider->init(
			$this->logger,
			$this->manager,
			$hookContainer,
			new HashConfig( [
				MainConfigNames::ObjectCacheSessionExpiry => 3600,
				MainConfigNames::RateLimits => [
					'emailauthemails' => [ '&can-bypass' => false, 'user-global' => [ 10, 3600 ] ],
				],
			] ),
			$this->createNoOpMock( UserNameUtils::class )
		);
	}

	public function testGetAuthenticationRequests() {
		$reqs = $this->provider->getAuthenticationRequests( AuthManager::ACTION_LOGIN,
			[ 'username' => 'Foo' ] );
		$this->assertSame( [], $reqs );
	}

	public function testSecondaryAuthentication() {
		// no action by default
		$user = $this->getMockUser( true );
		$response = $this->provider->beginSecondaryAuthentication( $user, [] );
		$this->assertSame( AuthenticationResponse::PASS, $response->status );

		// require token when instructed by hook
		$this->setTemporaryHook( 'EmailAuthRequireToken', static function ( $user, &$verificationRequired ) {
			$verificationRequired = true;
		} );
		$this->session->clear();
		$user = $this->getMockUser( true );
		$user->expects( $this->once() )->method( 'sendMail' )->willReturn( Status::newGood() );
		$response = $this->provider->beginSecondaryAuthentication( $user, [] );
		$this->assertSame( AuthenticationResponse::UI, $response->status );
		$response = $this->provider->continueSecondaryAuthentication( $user,
			AuthenticationRequest::loadRequestsFromSubmission( $response->neededRequests,
				[ 'token' => '123abc' ] ) );
		$this->assertSame( AuthenticationResponse::UI, $response->status );
		$this->assertSame( 'error', $response->messageType );
		$response = $this->provider->continueSecondaryAuthentication( $user,
			AuthenticationRequest::loadRequestsFromSubmission( $response->neededRequests,
				[ 'token' => $this->manager->getAuthenticationSessionData( 'EmailAuthToken' ) ] ) );
		$this->assertSame( AuthenticationResponse::PASS, $response->status );

		// Don't require a token when reauthenticating
		$this->session->clear();
		$user = $this->getMockUser( true );
		$elevatedSecurityReq = TestingAccessWrapper::construct( ElevatedSecurityAuthenticationRequest::class );
		$elevatedSecurityReq->securityLevel = 'foo';
		$response = $this->provider->beginSecondaryAuthentication( $user, [ $elevatedSecurityReq ] );
		$this->assertSame( AuthenticationResponse::PASS, $response->status );

		// abort after 4 failed attempts
		$this->session->clear();
		$user = $this->getMockUser( true );
		$user->expects( $this->once() )->method( 'sendMail' )->willReturn( Status::newGood() );
		$response = $this->provider->beginSecondaryAuthentication( $user, [] );
		$this->assertSame( AuthenticationResponse::UI, $response->status );
		$this->assertSame( 'warning', $response->messageType );
		foreach ( range( 1, 3 ) as $i ) {
			$response = $this->provider->continueSecondaryAuthentication( $user,
				AuthenticationRequest::loadRequestsFromSubmission( $response->neededRequests,
					[ 'token' => 'false' ] ) );
			$this->assertSame( AuthenticationResponse::UI, $response->status );
			$this->assertSame( 'error', $response->messageType );
		}
		$response = $this->provider->continueSecondaryAuthentication( $user,
			AuthenticationRequest::loadRequestsFromSubmission( $response->neededRequests,
				[ 'token' => 'false' ] ) );
		$this->assertSame( AuthenticationResponse::FAIL, $response->status );

		// allows users with no confirmed email address, and confirm their email on success
		$this->session->clear();
		$user = $this->createDbUserWithUnconfirmedEmail( 'FooBar' );

		$response = $this->provider->beginSecondaryAuthentication( $user, [] );
		$this->assertSame( AuthenticationResponse::UI, $response->status );

		$token = $this->session->get( 'EmailAuthToken' );
		$response = $this->provider->continueSecondaryAuthentication( $user,
			AuthenticationRequest::loadRequestsFromSubmission( $response->neededRequests,
				[ 'token' => $token ] ) );
		$this->assertSame( AuthenticationResponse::PASS, $response->status );

		// do not confirm an email address if it's not the same one the code was sent to
		$this->session->clear();
		$user = $this->createDbUserWithUnconfirmedEmail( 'FooBar' );

		$response = $this->provider->beginSecondaryAuthentication( $user, [] );
		$this->assertSame( AuthenticationResponse::UI, $response->status );

		$user = $this->getMockUser( false, 'a@c.com' );
		$token = $this->session->get( 'EmailAuthToken' );
		$response = $this->provider->continueSecondaryAuthentication( $user,
			AuthenticationRequest::loadRequestsFromSubmission( $response->neededRequests,
				[ 'token' => $token ] ) );
		$this->assertSame( AuthenticationResponse::PASS, $response->status );

		// ignores users with no email address
		$this->session->clear();
		$user = $this->getMockUserNoEmail();
		$response = $this->provider->beginSecondaryAuthentication( $user, [] );
		$this->assertSame( AuthenticationResponse::PASS, $response->status );

		// messages can be changed
		$this->setTemporaryHook( 'EmailAuthRequireToken', static function ( $user, &$verificationRequired,
			&$formMessage, &$subjectMessage, &$bodyMessage, &$bodyMessageHtml
		) {
			$verificationRequired = true;
			$formMessage = wfMessage( 'form' );
			$subjectMessage = 'subject';
			$bodyMessage = 'body';
			$bodyMessageHtml = 'body-html';
		} );
		$this->session->clear();
		$user = $this->getMockUser( true );
		$user->expects( $this->once() )->method( 'sendMail' )
			->willReturnCallback( static function ( $s, $b ) use ( &$subject2, &$bodyText2, &$bodyHtml2 ) {
				$subject2 = $s;
				$bodyText2 = $b['text'];
				$bodyHtml2 = $b['html'];
				return Status::newGood();
			} );
		$response = $this->provider->beginSecondaryAuthentication( $user, [] );
		$this->assertSame( AuthenticationResponse::UI, $response->status );
		$this->assertSame( 'form', $response->message->getKey() );
		$this->assertSame( 'subject', $subject2 );
		$this->assertSame( 'body', $bodyText2 );
		$this->assertSame( 'body-html', $bodyHtml2 );
	}

	private function createDbUserWithUnconfirmedEmail( string $name ) {
		$userFactory = $this->getServiceContainer()->getUserFactory();

		$user = $userFactory->newFromName( $name );
		if ( !$user ) {
			$user = $userFactory->newAnonymous( $name );
		} elseif ( !$user->getId() ) {
			$user->setEmail( $name . '@example.com' );
			$user->addToDatabase();
		}

		$this->setTemporaryHook( 'EmailAuthRequireToken', static function (
			$user, &$verificationRequired, &$formMessage, &$subjectMessage, &$bodyMessage, &$bodyMessageHtml
		) {
			$verificationRequired = true;
			$formMessage = wfMessage( 'form' );
			$subjectMessage = 'subject';
			$bodyMessage = 'body';
			$bodyMessageHtml = 'body-html';
		} );

		return $user;
	}

	public function testFailedVerificationLogsToCheckUser() {
		$hookContainer = $this->createHookContainer( [
			'EmailAuthRequireToken' => static function ( $user, &$verificationRequired ) {
				$verificationRequired = true;
			}
		] );

		$checkUserLogger = $this->createMock( EmailAuthCheckUserLogger::class );
		$checkUserLogger->expects( $this->once() )->method( 'logFailedVerification' );

		$services = $this->getServiceContainer();
		$provider = new EmailAuthSecondaryAuthenticationProvider(
			$services->getFormatterFactory(),
			$checkUserLogger,
			$services->getConfigFactory(),
			$hookContainer,
		);
		$provider->init(
			$this->logger,
			$this->manager,
			$hookContainer,
			new HashConfig( [ MainConfigNames::ObjectCacheSessionExpiry => 3600 ] ),
			$this->createNoOpMock( UserNameUtils::class )
		);

		$this->session->clear();
		$user = $this->getMockUser( true );
		$user->expects( $this->once() )->method( 'sendMail' )->willReturn( Status::newGood() );
		$begin = $provider->beginSecondaryAuthentication( $user, [] );
		$response = $provider->continueSecondaryAuthentication( $user,
			AuthenticationRequest::loadRequestsFromSubmission(
				$begin->neededRequests,
				[ 'token' => 'wrong1' ]
			) );
		$this->assertSame( AuthenticationResponse::UI, $response->status );
	}

	public function testSuccessfulVerificationLogsToCheckUser() {
		$hookContainer = $this->createHookContainer( [
			'EmailAuthRequireToken' => static function ( $user, &$verificationRequired ) {
				$verificationRequired = true;
			}
		] );

		$checkUserLogger = $this->createMock( EmailAuthCheckUserLogger::class );
		$checkUserLogger->expects( $this->once() )->method( 'logSuccessfulVerification' );

		$services = $this->getServiceContainer();
		$provider = new EmailAuthSecondaryAuthenticationProvider(
			$services->getFormatterFactory(),
			$checkUserLogger,
			$services->getConfigFactory(),
			$hookContainer,
		);
		$provider->init(
			$this->logger,
			$this->manager,
			$hookContainer,
			new HashConfig( [ MainConfigNames::ObjectCacheSessionExpiry => 3600 ] ),
			$this->createNoOpMock( UserNameUtils::class )
		);

		$this->session->clear();
		$user = $this->getMockUser( true );
		$user->expects( $this->once() )->method( 'sendMail' )->willReturn( Status::newGood() );
		$begin = $provider->beginSecondaryAuthentication( $user, [] );
		$response = $provider->continueSecondaryAuthentication( $user,
			AuthenticationRequest::loadRequestsFromSubmission(
				$begin->neededRequests,
				[ 'token' => $this->manager->getAuthenticationSessionData( 'EmailAuthToken' ) ]
			) );
		$this->assertSame( AuthenticationResponse::PASS, $response->status );
	}

	public function testPingLimiterThrottling() {
		$this->setTemporaryHook( 'EmailAuthRequireToken', static function ( $user, &$verificationRequired ) {
			$verificationRequired = true;
		} );

		// under the limit - pingLimiter returns false, an email is sent
		$user = $this->getMockUser( true );
		$user->expects( $this->exactly( 2 ) )->method( 'sendMail' )->willReturn( Status::newGood() );
		$user->method( 'pingLimiter' )->willReturn( false );
		for ( $i = 0; $i < 2; $i++ ) {
			$response = $this->provider->beginSecondaryAuthentication( $user, [] );
			$this->assertSame( AuthenticationResponse::UI, $response->status );
			$this->assertNotSame( 'emailauth-throttled', $response->message->getKey() );
		}

		// over the limit - pingLimiter returns true, do not send email
		$this->session->clear();
		$user = $this->getMockUser( true );
		$user->expects( $this->never() )->method( 'sendMail' );
		$user->method( 'pingLimiter' )->willReturn( true );
		$response = $this->provider->beginSecondaryAuthentication( $user, [] );
		$this->assertSame( AuthenticationResponse::UI, $response->status );
		$this->assertSame( 'error', $response->messageType );
		$this->assertSame( 'emailauth-throttled', $response->message->getKey() );

		// no code was sent, so no submitted code may pass
		foreach ( [ ' ', '000000' ] as $code ) {
			$response = $this->provider->continueSecondaryAuthentication( $user,
				AuthenticationRequest::loadRequestsFromSubmission( $response->neededRequests,
					[ 'token' => $code ] ) );
			$this->assertSame( AuthenticationResponse::UI, $response->status );
			$this->assertSame( 'emailauth-login-failure', $response->message->getKey() );
		}
	}

	public function testBeginSecondaryAccountCreation() {
		$response = $this->provider->beginSecondaryAccountCreation( User::newFromName( 'Foo' ),
			User::newFromName( 'Bar' ), [] );
		$this->assertThat( $response->status, $this->logicalOr( $this->identicalTo(
			AuthenticationResponse::PASS ), $this->identicalTo( AuthenticationResponse::ABSTAIN ) ) );
	}

	public function testBeginSecondaryAuthenticationStoresChallengeUserId(): void {
		$this->setTemporaryHook( 'EmailAuthRequireToken', static function ( $user, &$verificationRequired ) {
			$verificationRequired = true;
		} );

		$this->session->clear();
		$user = $this->getMockUser( true );
		$user->expects( $this->once() )->method( 'sendMail' )->willReturn( Status::newGood() );
		$response = $this->provider->beginSecondaryAuthentication( $user, [] );
		$this->assertSame( AuthenticationResponse::UI, $response->status );

		$this->assertSame(
			$user->getId(),
			$this->manager->getAuthenticationSessionData( 'EmailAuthChallengeUserID' )
		);
	}

	protected function getMockUser( $isEmailConfirmed, $email = 'a@b.com' ) {
		$user = $this->getMockBuilder( User::class )
			->onlyMethods( [
				'isEmailConfirmed',
				'sendMail',
				'getEmail',
				'confirmEmail',
				'saveSettings',
				'pingLimiter'
			] )->getMock();
		$user->method( 'isEmailConfirmed' )->willReturn( $isEmailConfirmed );
		$user->method( 'getEmail' )->willReturn( 'a@b.com' );
		if ( $isEmailConfirmed ) {
			$user->expects( $this->never() )->method( 'confirmEmail' );
			$user->expects( $this->never() )->method( 'saveSettings' );
		}
		/** @var User $user */
		$user->mName = 'Foo';
		$user->mFrom = 'name';
		TestingAccessWrapper::newFromObject( $user )->setItemLoaded( 'name' );
		return $user;
	}

	private function getMockUserNoEmail() {
		$user = $this->getMockBuilder( User::class )
			->onlyMethods( [ 'getEmail', 'isEmailConfirmed', 'sendMail' ] )->getMock();
		$user->method( 'isEmailConfirmed' )->willReturn( false );
		$user->method( 'getEmail' )->willReturn( '' );
		/** @var User $user */
		$user->mName = 'Foo';
		$user->mFrom = 'name';
		TestingAccessWrapper::newFromObject( $user )->setItemLoaded( 'name' );
		return $user;
	}

	public static function provideMaskDomainData() {
		return [
			[ '***.***', '✅' ],
			[ '***.***', 'ⷘ⸴⿶Ⲛ⩩⬪➸⟇※ⓑ⌿✁⦲⇖' ],
			[ '***.***', 'junk' ],
			[ '***.***', 'example.com' ],
			[ '***.***', 'net.asdfasdfasdf.1' ],
			[ 'gmail.com', 'gmail.com' ],
			[ 'googlemail.com', 'googlemail.com' ],
			[ 'yahoo.com', 'yahoo.com' ],
			[ 'hotmail.com', 'hotmail.com' ]
		];
	}

	/**
	 * @dataProvider provideMaskDomainData
	 */
	public function testMaskDomain( $maskedDomain, $origDomain ) {
		$wrappedProvider = TestingAccessWrapper::newFromObject( $this->provider );
		$this->assertSame( $maskedDomain, $wrappedProvider->maskDomain( $origDomain ) );
	}

	public static function provideMaskEmailData() {
		return [
			[ 't***@***.***', 'tester@example.com' ],
			[ '*@***.***', 'a@domain.com' ],
			[ '***@***.***', 'invalidemail' ],
			[ 'f***@***.***', 'foo@@bar.com' ],
			[ '***@***.***', '@bar.com' ],
			[ '***@***.***', 'foo@' ],
			[ '***@***.***', 'foo@' ],
			[ '***@***.***', '' ],
			[ 't***@gmail.com', 'tester@gmail.com' ],
			[ '*@gmail.com', 'a@gmail.com' ],
			[ '***@***.***', 'gmail.com' ]
		];
	}

	/**
	 * @dataProvider provideMaskEmailData
	 */
	public function testMaskEmail( $emailMasked, $email ) {
		$wrappedProvider = TestingAccessWrapper::newFromObject( $this->provider );
		$this->assertSame( $emailMasked, $wrappedProvider->maskEmail( $email ) );
	}
}
