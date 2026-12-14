/* OSINT Desk extension: context menus, address-bar keyword, and the lookup window.
   Self-contained (no imports) so it runs as a Chrome service worker and a Firefox
   background script. It never calls the desk itself; the lookup page does. */
"use strict";

const MAX_QUERY = 20000;

function lookupUrl(text) {
  const q = String(text || "").slice(0, MAX_QUERY);
  return chrome.runtime.getURL("popup.html") + "?win=1&q=" + encodeURIComponent(q);
}

function openLookupWindow(text) {
  chrome.windows.create({ url: lookupUrl(text), type: "popup", width: 460, height: 720 });
}

function buildMenus() {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: "osint-selection",
      title: "Look up “%s” in OSINT Desk",
      contexts: ["selection"],
    });
    chrome.contextMenus.create({
      id: "osint-link",
      title: "Look up this link in OSINT Desk",
      contexts: ["link"],
    });
    chrome.contextMenus.create({
      id: "osint-page",
      title: "Look up this page's domain in OSINT Desk",
      contexts: ["page"],
      documentUrlPatterns: ["http://*/*", "https://*/*"],
    });
  });
}

chrome.runtime.onInstalled.addListener((details) => {
  buildMenus();
  if (details.reason === "install") chrome.runtime.openOptionsPage();
});
chrome.runtime.onStartup && chrome.runtime.onStartup.addListener(buildMenus);

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId === "osint-selection" && info.selectionText) {
    openLookupWindow(info.selectionText);
  } else if (info.menuItemId === "osint-link" && info.linkUrl) {
    openLookupWindow(info.linkUrl);
  } else if (info.menuItemId === "osint-page") {
    const url = info.pageUrl || (tab && tab.url) || "";
    try {
      openLookupWindow(new URL(url).hostname);
    } catch (_) {
      /* not a web page */
    }
  }
});

if (chrome.omnibox) {
  chrome.omnibox.setDefaultSuggestion({ description: "Look up in OSINT Desk: %s" });
  chrome.omnibox.onInputEntered.addListener((text, disposition) => {
    const url = lookupUrl(text).replace("?win=1&", "?tab=1&");
    if (disposition === "currentTab") chrome.tabs.update({ url });
    else chrome.tabs.create({ url, active: disposition !== "newBackgroundTab" });
  });
}
