# Extension Analysis Key Points

| Field | Risk signal |
|------|----------|
| host_permissions `<all_urls>` | can read and write any site |
| webRequestBlocking | man-in-the-middle style rewriting |
| nativeMessaging | out of the browser to the local machine |
| externally_connectable | web pages can drive the extension |

MV3: pay attention to the service_worker lifecycle and declarativeNetRequest.