<#-- Phone approval's own page, for themes without one (a theme's login-phone-approval.ftl wins).
     The number to pick on the phone, checked every two seconds: a POST of poll answers {done, action} without
     moving the sign-in on and hands back a fresh action URL; once done the form is sent for real. -->
<#import "template.ftl" as layout>
<@layout.registrationLayout displayMessage=false; section>
    <#if section = "header">
        Approve on your phone
    <#elseif section = "form">
        <p>Open the notification on your phone and tap this number.</p>
        <p id="approval-number" style="font-size:3rem;font-weight:600;text-align:center;letter-spacing:.06em;margin:1rem 0">${approvalNumber!""}</p>
        <p role="status" aria-live="polite" style="text-align:center">Waiting for your phone…</p>
        <#-- Visible always, so the page still works where a strict Content-Security-Policy blocks the script. -->
        <form id="kc-approve-form" action="${url.loginAction}" method="post">
            <input class="${properties.kcButtonClass!} ${properties.kcButtonDefaultClass!}" type="submit" value="I answered on my phone"/>
        </form>
        <#if approvalCanSkip?? && approvalCanSkip>
            <form id="kc-skip-form" action="${url.loginAction}" method="post">
                <input type="hidden" name="skip" value="true"/>
                <button type="submit" class="${properties.kcButtonClass!} ${properties.kcButtonDefaultClass!}">Sign in another way</button>
            </form>
        </#if>
        <script>
        (function () {
            var form = document.getElementById("kc-approve-form"), skip = document.getElementById("kc-skip-form");
            var action = form.action, stopped = false;
            var deadline = Date.now() + (${(approvalTtl!60)?c} + 5) * 1000;
            function go() { if (stopped) return; stopped = true; form.action = action; form.submit(); }
            function check() {
                if (Date.now() > deadline) return go();
                fetch(action, { method: "POST", credentials: "same-origin", body: "poll=true",
                                headers: { "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json" } })
                    .then(function (r) {
                        if ((r.headers.get("Content-Type") || "").indexOf("json") < 0) return go();
                        return r.json().then(function (a) {
                            // Keycloak spends an action URL per post: both forms follow the fresh one.
                            action = a.action; form.action = action; if (skip) skip.action = action;
                            if (a.done) go(); else setTimeout(check, 2000);
                        });
                    })
                    .catch(function () { setTimeout(check, 2000); });
            }
            setTimeout(check, 2000);
        })();
        </script>
    </#if>
</@layout.registrationLayout>
