# Sunsetpatch

https://beingrealfrank.github.io/sunsetpatch/

Apple sunsets the Apple Ads Campaign Management API (api.searchads.apple.com/api/v5) on January 26, 2027. This is a free check that finds every affected call in a codebase and maps it to the Apple Ads Platform API. It runs in the browser, and there is also a one-file Python CLI (`sunset_scan.py`, standard library only). It also flags Google Custom Search JSON API (Jan 1, 2027), Exchange Online EWS (Apr 1, 2027), HubSpot v1-v4 and Keap XML-RPC.

```
python3 sunset_scan.py path/to/repo --md report.md
```

## Migration guides

- [Google Content API for Shopping to Merchant API (sunset Aug 18, 2026; shutdown early 2027)](https://beingrealfrank.github.io/sunsetpatch/google-content-api-for-shopping-to-merchant-api.html)
- [Content API for Shopping returns HTTP 410 Gone (content_api_sunset)](https://beingrealfrank.github.io/sunsetpatch/content-api-for-shopping-410-gone-content-api-sunset.html)
- [Merchant API 401 UNAUTHENTICATED: register your Cloud project](https://beingrealfrank.github.io/sunsetpatch/merchant-api-401-unauthenticated-registration.html)
- [Google Ads scripts and Apps Script ShoppingContent to the Merchant API](https://beingrealfrank.github.io/sunsetpatch/apps-script-google-ads-scripts-shoppingcontent-to-merchant-api.html)
- [Python build('content', 'v2.1') to the Merchant API](https://beingrealfrank.github.io/sunsetpatch/google-api-python-client-content-v2-1-to-merchant-api.html)
- [Node.js google.content('v2.1') to the Merchant API](https://beingrealfrank.github.io/sunsetpatch/nodejs-googleapis-google-content-to-merchant-api.html)
- [PHP ShoppingContent to the Merchant API](https://beingrealfrank.github.io/sunsetpatch/php-google-service-shoppingcontent-to-merchant-api.html)
- [Java, Go, Ruby and .NET Content API clients](https://beingrealfrank.github.io/sunsetpatch/java-go-ruby-dotnet-content-api-to-merchant-api.html)
- [New Relic REST API v2 end of life (July 31, 2027)](https://beingrealfrank.github.io/sunsetpatch/new-relic-rest-api-v2-end-of-life-2027.html)
- [New Relic deployments.json replacement: changeTrackingCreateEvent](https://beingrealfrank.github.io/sunsetpatch/new-relic-deployments-json-to-nerdgraph-change-tracking.html)
- [Apple Ads API v5 to Platform API (January 26, 2027)](https://beingrealfrank.github.io/sunsetpatch/apple-ads-api-v5-to-platform-api.html)
- [Apple Ads reports migration](https://beingrealfrank.github.io/sunsetpatch/apple-ads-reports-migration.html)
- [Google Custom Search JSON API replacement (January 1, 2027)](https://beingrealfrank.github.io/sunsetpatch/google-custom-search-json-api-replacement.html)
- [Exchange Online EWS to Microsoft Graph (April 1, 2027)](https://beingrealfrank.github.io/sunsetpatch/exchange-online-ews-to-microsoft-graph.html)
- [exchangelib and EWS Managed API to Microsoft Graph](https://beingrealfrank.github.io/sunsetpatch/exchangelib-ews-managed-api-to-microsoft-graph.html)
- [HubSpot v4 API unsupported (March 30, 2027)](https://beingrealfrank.github.io/sunsetpatch/hubspot-v4-api-unsupported-2027.html)
- [Keap XML-RPC deprecation (March 2027)](https://beingrealfrank.github.io/sunsetpatch/keap-xml-rpc-deprecation-2027.html)
- [API shutdown calendar 2027](https://beingrealfrank.github.io/sunsetpatch/api-shutdown-calendar-2027.html)
- [Grep patterns to find every sunsetting API call](https://beingrealfrank.github.io/sunsetpatch/find-sunsetting-api-calls-in-your-code.html)

The scanner also covers the Google Content API for Shopping (Merchant API migration) and New Relic REST API v2.

Fixed-price migrations: see the site.

Not affiliated with or endorsed by Apple, Google, Microsoft, HubSpot or Keap.
