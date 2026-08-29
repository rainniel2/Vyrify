// Registers the service worker and wires up the "Install app" button.
// Kept separate from script.js so the checker logic stays untouched.
(function () {
    if ("serviceWorker" in navigator) {
        window.addEventListener("load", function () {
            navigator.serviceWorker
                .register("service-worker.js")
                .catch(function () {
                    // Offline support just won't be available this
                    // session — the checker still works fully online.
                });
        });
    }

    var installButton = document.querySelector("#installButton");

    if (!installButton) {
        return;
    }

    function isStandalone() {
        return (
            window.matchMedia("(display-mode: standalone)").matches ||
            window.navigator.standalone === true
        );
    }

    function isIos() {
        return /iphone|ipad|ipod/i.test(window.navigator.userAgent);
    }

    if (isStandalone()) {
        return;
    }

    var deferredPrompt = null;

    window.addEventListener("beforeinstallprompt", function (event) {
        event.preventDefault();
        deferredPrompt = event;
        installButton.classList.remove("hidden");
    });

    window.addEventListener("appinstalled", function () {
        deferredPrompt = null;
        installButton.classList.add("hidden");
    });

    // iOS Safari has no install-prompt API, but still supports
    // "Add to Home Screen" manually — show the button with a short tip.
    if (isIos()) {
        installButton.classList.remove("hidden");
    }

    function showIosTip() {
        var existing = document.querySelector("#iosInstallTip");

        if (existing) {
            existing.remove();
            return;
        }

        var tip = document.createElement("div");
        tip.id = "iosInstallTip";
        tip.className = "ios-install-tip";
        tip.setAttribute("role", "status");
        tip.textContent =
            'Tap the Share icon, then "Add to Home Screen" to install Vyrify.';

        installButton.insertAdjacentElement("afterend", tip);

        window.setTimeout(function () {
            tip.remove();
        }, 6000);
    }

    installButton.addEventListener("click", function () {
        if (deferredPrompt) {
            deferredPrompt.prompt();

            deferredPrompt.userChoice.finally(function () {
                deferredPrompt = null;
                installButton.classList.add("hidden");
            });

            return;
        }

        showIosTip();
    });
})();
