import React, { useState, useEffect } from 'react';
import { QRCodeSVG } from 'qrcode.react';
import './App.css';

// Keep the API address that your existing frontend uses.
const API_BASE = 'http://localhost:5000';

export default function App() {
  const [authData, setAuthData] = useState(null);
  const [status, setStatus] = useState('IDLE');
  const [error, setError] = useState('');

  // Generate a new QR authentication session
  const initiateAuth = async () => {
    try {
      setAuthData(null);
      setError('');
      setStatus('PENDING');

      const res = await fetch(`${API_BASE}/api/auth/initiate`);
      const data = await res.json();

      if (!res.ok) {
        throw new Error(data.error || 'Could not generate QR code');
      }

      setAuthData(data);
    } catch (err) {
      console.error('Failed to start authentication:', err);
      setError(err.message);
      setStatus('IDLE');
    }
  };

  // Automatically check mobile authentication status
  useEffect(() => {
    if (!authData || status !== 'PENDING') return;

    const interval = setInterval(async () => {
      try {
        const res = await fetch(
          `${API_BASE}/api/auth/status/${authData.sessionId}`
        );

        const data = await res.json();

        if (data.status === 'SUCCESS') {
          setStatus('SUCCESS');
          clearInterval(interval);
        } else if (data.status === 'REJECTED') {
          setStatus('REJECTED');
          clearInterval(interval);
        } else if (data.status === 'LOCKED') {
          setStatus('LOCKED');
          clearInterval(interval);
        } else if (data.status === 'EXPIRED' || res.status === 404) {
          setStatus('EXPIRED');
          clearInterval(interval);
        }
      } catch (err) {
        console.error('Status polling error:', err);
      }
    }, 2000);

    return () => clearInterval(interval);
  }, [authData, status]);

  // Reset the application
  const resetLogin = () => {
    setAuthData(null);
    setError('');
    setStatus('IDLE');
  };

  const buttonStyle = {
    marginTop: '1rem',
    padding: '10px 20px',
    background: '#38bdf8',
    color: '#0f172a',
    border: 'none',
    borderRadius: '5px',
    cursor: 'pointer',
    fontWeight: 'bold'
  };

  return (
    <div
      className="container"
      style={{
        textAlign: 'center',
        padding: '3rem',
        fontFamily: 'sans-serif',
        background: '#0f172a',
        color: '#f8fafc',
        minHeight: '100vh'
      }}
    >
      <h1>Secure QR Zero-Trust Login</h1>

      {status === 'IDLE' && (
        <>
          <button onClick={initiateAuth} style={buttonStyle}>
            Generate QR Code
          </button>

          {error && (
            <p style={{ color: '#f87171' }}>{error}</p>
          )}
        </>
      )}

      {status === 'PENDING' && (
        <div style={{ marginTop: '2rem' }}>
          {authData ? (
            <>
              <div
                style={{
                  background: 'white',
                  padding: '20px',
                  display: 'inline-block',
                  borderRadius: '10px'
                }}
              >
                <QRCodeSVG value={authData.qrData} size={220} />
              </div>

              <p style={{ color: '#94a3b8' }}>
                Scan this QR code using your mobile phone.
              </p>

              <p style={{ color: '#facc15' }}>
                Waiting for mobile authentication...
              </p>
            </>
          ) : (
            <p>Generating your QR code...</p>
          )}
        </div>
      )}

      {status === 'SUCCESS' && (
        <div style={{ marginTop: '3rem' }}>
          <h2 style={{ color: '#4ade80' }}>
            🎉 Authentication Successful!
          </h2>
          <p>Your mobile device approved this login.</p>
          <button onClick={resetLogin} style={buttonStyle}>
            Reset Login
          </button>
        </div>
      )}

      {status === 'REJECTED' && (
        <div style={{ marginTop: '3rem' }}>
          <h2 style={{ color: '#f87171' }}>
            ✕ Login Rejected
          </h2>
          <p>The mobile device rejected this login request.</p>
          <button onClick={resetLogin} style={buttonStyle}>
            Try Again
          </button>
        </div>
      )}

      {status === 'LOCKED' && (
        <div style={{ marginTop: '3rem' }}>
          <h2 style={{ color: '#f87171' }}>
            🔒 Authentication Locked
          </h2>
          <p>Too many incorrect PIN attempts.</p>
          <button onClick={resetLogin} style={buttonStyle}>
            Generate New QR
          </button>
        </div>
      )}

      {status === 'EXPIRED' && (
        <div style={{ marginTop: '3rem' }}>
          <h2 style={{ color: '#f87171' }}>
            ⏳ Session Expired
          </h2>
          <p>Please generate a new QR code.</p>
          <button onClick={initiateAuth} style={buttonStyle}>
            Generate New QR
          </button>
        </div>
      )}
    </div>
  );
}
