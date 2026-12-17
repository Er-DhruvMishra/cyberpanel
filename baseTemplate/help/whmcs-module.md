# WHMCS module

The IndiansCloud module lets WHMCS create, suspend, unsuspend, upgrade and terminate hosting accounts on this panel, log clients in with one click, report disk and bandwidth use, and import the accounts that already exist here.

[Download the WHMCS module (zip)](/static/baseTemplate/downloads/indianscloud-whmcs-module.zip)

## 1. Install the module in WHMCS

1. Unzip the download in your WHMCS folder. It contains `modules/servers/indianscloud/`, so the files land in `<whmcs>/modules/servers/indianscloud/`.
2. Make the folder readable by the web server user that runs WHMCS.

## 2. Create an API token in the panel

1. As the administrator (or a reseller), open **Users → API Access** and turn on API access for the account WHMCS will use.
2. Open [API tokens](/apitokens/), create a token with the **Provisioning** scope and copy it. It is shown only once.
3. Optional: limit the token to the IP address WHMCS connects from. If WHMCS runs on this same server, allow this server's public IP.

## 3. Add the server in WHMCS

In WHMCS, go to **Configuration → System Settings → Servers → Add New Server**:

- **Module:** IndiansCloud
- **Hostname:** the panel's domain, without `https://` or a port
- **IP Address:** the panel server's IP
- **Username:** the token's account (for example `admin`), or leave it empty
- **Password:** the `ictk_…` token
- **Access Hash:** leave empty
- **Secure:** ticked, **Port:** `8090`
- **Server Status Address:** `https://<your-domain>/status/` if the WHMCS status script is installed there
- **Nameservers:** the panel's nameservers and their IP addresses

Click **Test Connection**. It should report success.

## 4. Set up products

Open each hosting product → **Module Settings**:

- **Module:** IndiansCloud, and a server group that contains the new server
- **Package Name:** the panel package to use, for example `Default`
- **PHP Version**, **Reseller Account**, **ACL**, **Websites Limit:** as needed
- **Website Update Emails:** `client` sends the client the website's emails (creation report, monthly uptime, down and resource alerts, changes, malware findings); `none` turns them off

## 5. Import existing accounts

Go to **Utilities → Server Sync**, choose the IndiansCloud server and click **Analyse**. Each panel account is offered as one service: its username, its first website as the domain and that website's package as the product. Tick the accounts to import. Administrator accounts are not offered, because they cannot be suspended or terminated through the API; move a website to a client account first if it should be billed.

## What WHMCS can do afterwards

- **Create:** adds the account and its first website.
- **Suspend / Unsuspend:** all of the account's websites, and its panel login.
- **Terminate:** removes the account and its websites.
- **Change Password** and **Change Package**.
- **Login to IndiansCloud:** one-click sign-in for the client and for admins.
- **Usage Update:** disk and bandwidth figures for each service.

## Troubleshooting

- **"This API token is not allowed from this IP address (the request came from …)":** add the address shown to the token's allowed IPs, or create a token without an IP limit.
- **"Missing API username" or an authentication error:** the Password field must hold the whole `ictk_…` token.
- **Could not reach the panel:** check the hostname, port 8090 in the firewall, and that the panel's certificate is valid for that hostname.
- Every call is recorded in WHMCS under **Utilities → Logs → Module Log** (enable module logging there), with the token and passwords masked.
