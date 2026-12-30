# Troubleshooting VaultShare locally

## The verification email never arrived

The default Docker setup delivers mail to [Mailpit](http://127.0.0.1:8025). Open the newest message for your address. In VaultShare, select **Verify email or request a new link**, paste the verification token and select **Verify Email**. Requesting another email replaces the previous token.

## Sign-in shows a retry countdown

Wait for the countdown to finish. A separate account lockout can follow repeated incorrect passwords. Use **Forgot password?** if you need to reset your password.

## A downloaded file looks unreadable

- A standard download opens in the original application's file format.
- For a browser-encrypted download, select **Decrypt .enc file** and enter the matching key and IV. Open the newly saved copy. The encrypted download stays unchanged.
- If an older download ends in ".pdf (2)", make a copy named "report (2).pdf" and open it with a PDF reader. Only do this if the original was a PDF.

Keep keys and verification tokens out of screenshots and issue reports. See [Security](SECURITY.md) for details.
