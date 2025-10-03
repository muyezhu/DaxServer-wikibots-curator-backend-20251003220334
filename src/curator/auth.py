from mwoauth import ConsumerToken, Handshaker, RequestToken
from fastapi import APIRouter, Request, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel
import os

router = APIRouter(prefix="/auth", tags=["auth"])

class APIKeyRequest(BaseModel):
    api_key: str

consumer_token = ConsumerToken(
    os.environ.get('OAUTH_CLIENT_ID'),
    os.environ.get('OAUTH_CLIENT_SECRET')
)

handshaker = Handshaker(
    "https://commons.wikimedia.org/w/index.php",
    consumer_token,
    user_agent='Curator / Toolforge curator.toolforge.org / Wikimedia Commons User:DaxServer'
)


@router.post('/register')
async def register(request: Request, api_key_request: APIKeyRequest):
    """
    Register a session using API key authentication.
    
    This endpoint verifies the provided API key against the X_API_KEY environment variable.
    If the key matches, it sets the session with the username from X_USERNAME environment variable,
    allowing the verify_user function to pass for this session.
    
    Args:
        request: The FastAPI request object
        api_key_request: The API key in the request body
        
    Returns:
        JSONResponse with success message and username if authenticated
        
    Raises:
        HTTPException: 401 if API key is invalid or environment variables are not set
    """
    x_api_key = os.environ.get('X_API_KEY')
    x_username = os.environ.get('X_USERNAME')
    
    # Check if environment variables are set
    if not x_api_key or not x_username:
        raise HTTPException(
            status_code=500,
            detail="Server configuration error: Required environment variables not set"
        )
    
    # Verify the API key
    if api_key_request.api_key != x_api_key:
        raise HTTPException(
            status_code=401,
            detail="Invalid API key"
        )
    
    # Set the session with the username from X_USERNAME
    # This mimics the structure used by the OAuth callback
    request.session['user'] = {
        'username': x_username
    }
    
    return JSONResponse({
        'message': 'Authentication successful',
        'username': x_username
    })


@router.get('/login')
async def login(request: Request):
    try:
        redirect, request_token = handshaker.initiate()
        request.session['request_token'] = request_token
        return RedirectResponse(url=redirect)
    except Exception as e:
        return HTMLResponse(f'Failed to initiate OAuth: {str(e)}', status_code=500)


@router.get('/callback')
async def auth(request: Request):
    if 'request_token' not in request.session:
        return HTMLResponse('No request token in session', status_code=400)

    # Validate that we have the required callback parameters
    if not request.query_params.get('oauth_token') or not request.query_params.get('oauth_verifier'):
        return HTMLResponse('Missing required OAuth parameters', status_code=400)

    request_token = RequestToken(
        key=request.session['request_token'][0],
        secret=request.session['request_token'][1],
    )
    response_qs = str(request.url.query)

    try:
        access_token = handshaker.complete(request_token, response_qs)
        identity = handshaker.identify(access_token)
        request.session['user'] = dict(identity)

        # Clear the request token as it's no longer needed
        request.session.pop('request_token', None)

        return RedirectResponse(url='/')
    except ValueError as e:
        return HTMLResponse(f'Invalid OAuth response: {str(e)}', status_code=400)
    except Exception as e:
        return HTMLResponse(f'Authentication failed: {str(e)}', status_code=500)


@router.get('/logout')
async def logout(request: Request):
    request.session.pop('user', None)
    request.session.pop('request_token', None)
    return RedirectResponse(url='/')


@router.get('/whoami', name='whoami')
async def whoami(request: Request):
    user = request.session.get('user')
    if user:
        return JSONResponse({
            "username": user.get('username'),
            "authorized": os.getenv('X_USERNAME') == user.get('username'),
        })
    return JSONResponse({'message': 'Not authenticated'}, status_code=401)
