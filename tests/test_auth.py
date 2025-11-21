import os

# Unfortunately, we have to do this here since 'toolforge.py' gets the environment value
# and caches it upon import. This is necessary for the 'test_auth_passes_verify_user' test
os.environ['X_USERNAME'] = 'test-user'

import base64
import unittest
import json
from unittest.mock import patch
from fastapi import status, Request
from fastapi.testclient import TestClient
from curator.main import app
from curator.toolforge import verify_user

class AuthenticationTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        # Setup a new client for each test so we ensure a clean session
        self.client = TestClient(app)

    # Helper method for decoding JWT session cookie back into our session object
    def decode_session(self, session_cookie):
        session_data = session_cookie.split('.')[0] # Extract JWT payload
        session_decoded = base64.b64decode(session_data).decode('utf-8') # Decode JWT payload
        return json.loads(session_decoded)

    def test_correct_api_key(self):
        with patch.dict(os.environ, {'X_API_KEY': 'test-key', 'X_USERNAME': 'test-user'}, clear=True):
            # Since our request API key matches the environment API key, this should work
            response = self.client.post('/auth/register', json={'api_key': 'test-key'})
            assert response.status_code == status.HTTP_200_OK
            assert response.json() == {'message': 'Authenticated'}
            
            assert 'session' in self.client.cookies # Make sure our session is actually set

            # Verify session authentication by reading back our session cookie
            # We do this to isolate potential issues to the register functionality
            # We could also use the 'whoami' endpoint, but if that changes it might cause issues with the test
            session = self.decode_session(self.client.cookies.get('session'))
            
            # Verify that our session looks like we expect it to
            assert session == {"user": {"username": os.environ.get('X_USERNAME')}}

    def test_incorrect_api_key(self):
        with patch.dict(os.environ, {'X_API_KEY': 'test-key', 'X_USERNAME': 'test-user'}, clear=True):
            response = self.client.post('/auth/register', json={'api_key': 'wrong-key'})
            assert response.status_code == status.HTTP_401_UNAUTHORIZED
            assert response.json() == {'detail': 'Authentication issue: API key mismatch'}
            assert 'session' not in self.client.cookies # Session should not be set since we failed to authenticate

    def test_malformed_body(self):
        # Our request body model does not expect a 'wrong_field' field, but an 'api_key' field
        # This should raise a 422 HTTP error
        response = self.client.post('/auth/register', json={'wrong_field': 'test-key'})
        assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY

        error_details = response.json()['detail'][0]

        # Make sure that our error is actually coming from where we expect it to
        assert error_details['type'] == 'missing'
        assert error_details['loc'] == ['body', 'api_key']

        # Again, ensure no session is set since we sent an invalid request
        assert 'session' not in self.client.cookies

    def test_missing_api_key(self):
        # When either X_API_KEY or X_USERNAME are missing from the environment, we expect to get a HTTP 500 Internal Server Error response
        # Both of these issues have their own respective error messages
        with patch.dict(os.environ, {'X_USERNAME': 'test-user'}, clear=True):
            response = self.client.post('/auth/register', json={'api_key': 'placeholder'})
            assert response.status_code == status.HTTP_500_INTERNAL_SERVER_ERROR
            assert response.json() == {'detail': 'Server is misconfigured: API key not set'}

            assert 'session' not in self.client.cookies

    def test_missing_username(self):
        # When either X_API_KEY or X_USERNAME are missing from the environment, we expect to get a HTTP 500 Internal Server Error response
        # Both of these issues have their own respective error messages
        with patch.dict(os.environ, {'X_API_KEY': 'placeholder'}, clear=True):
            response = self.client.post('/auth/register', json={'api_key': 'placeholder'})
            assert response.status_code == status.HTTP_500_INTERNAL_SERVER_ERROR
            assert response.json() == {'detail': 'Server is misconfigured: Username not set'}

            assert 'session' not in self.client.cookies

    def test_missing_username_and_key(self):
        # When either X_API_KEY or X_USERNAME are missing from the environment, we expect to get a HTTP 500 Internal Server Error response
        # Both of these issues have their own respective error messages
        with patch.dict(os.environ, {}, clear=True):
            response = self.client.post('/auth/register', json={'api_key': 'placeholder'})
            assert response.status_code == status.HTTP_500_INTERNAL_SERVER_ERROR
            
            # Since both the username and API key are missing, the API key error will take precedence simply due to the order of the checks
            # within the method
            assert response.json() == {'detail': 'Server is misconfigured: API key not set'}

            assert 'session' not in self.client.cookies

    async def test_auth_passes_verify_user(self):
         with patch.dict(os.environ, {'X_API_KEY': 'test-key', 'X_USERNAME': 'test-user'}, clear=True):
            # Since our request API key matches the environment API key, this should work
            response = self.client.post('/auth/register', json={'api_key': 'test-key'})
            assert response.status_code == status.HTTP_200_OK
            assert response.json() == {'message': 'Authenticated'}
            
            assert 'session' in self.client.cookies # Make sure our session is actually set

            # Construct a mock request object based on our returned session data
            mock_request = Request(
                scope={
                    'type': 'http',
                    'session': self.decode_session(self.client.cookies.get('session'))
                }
            )

            # On success, 'verify_user' returns the session username, which should be
            # the same as X_USERNAME here.
            assert await verify_user(mock_request) == os.environ['X_USERNAME']
