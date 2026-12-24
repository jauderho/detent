# needs-review: machine-drafted Bengali translation; not yet checked by a native speaker.
## detent web admin UI — bn
## Source: locales/en-US/web.ftl. Same ids, same placeables.

## Status bar
status-brand = detent
status-online = সিস্টেম অনলাইন
status-clock-label = utc
status-mode-label = মোড
theme-toggle-aria = লাইট ও ডার্ক মোড পরিবর্তন করুন
theme-toggle-title = লাইট / ডার্ক পরিবর্তন করুন
status-skip-link = বিষয়বস্তুতে যান
status-locale-aria = ইন্টারফেস ভাষা

## catfu component layer
## Chrome the shared components render themselves. Content strings (field
## captions, table headers, banner copy) are supplied by the calling page.
component-countdown-remaining = অবশিষ্ট সময়
component-field-info = আরও তথ্য
component-modal-close = বন্ধ করুন
component-switch-off = বন্ধ
component-switch-on = চালু
component-table-empty = কোনো রেকর্ড নেই
component-table-region = ডেটা সারণি

## API failures
## docs/API.md: every failure is `{ code, message_id }`, and `message_id` is a
## Fluent id. src/api/messages.ts resolves it here; an id this build does not
## know falls back to `api-error-unknown`, so an id is never rendered raw.
##
## The first three are the console's own — a failure that never reached a
## server has no `message_id` to resolve. The rest mirror the ids the server
## sends, argument-free: locales/en-US/core.ftl interpolates `{$path}`,
## `{$reason}` and friends, and the API deliberately sends none of them.
api-error-network = কনসোল এই হোস্টে পৌঁছাতে পারেনি।
api-error-malformed = এই হোস্ট এমন একটি উত্তর পাঠিয়েছে যা কনসোল পড়তে পারেনি।
api-error-unknown = এই হোস্ট এমন একটি ব্যর্থতার কথা জানিয়েছে যার কোনো বিবরণ কনসোলের কাছে নেই।
core-edit-index-out-of-range = অভ্যন্তরীণ ত্রুটি: একটি সম্পাদনা ফাইলের বাইরের একটি লাইনকে নির্দেশ করেছে।
core-edit-line-break = মানে নতুন লাইন বা null বাইট থাকতে পারে না।
core-edit-unsupported = এই সম্পাদনা ফাইলের ফরম্যাটে প্রকাশ করা যায় না।
core-model-shape = প্রদত্ত কনফিগারেশন প্রত্যাশিত গঠনের নয়।
core-model-unrepresentable = এই ফাইলে এমন কিছু আছে যা সম্পাদক উপস্থাপন করতে পারে না।
core-parse-malformed = এই ফাইল তার মডিউল যে ফরম্যাট আশা করে তার সঙ্গে মেলে না।
ops-audit-failed = অডিট লগ পড়া যায়নি।
ops-audit-unavailable = অডিট লগ লেখা যায়নি, তাই অপারেশন প্রত্যাখ্যান করা হয়েছে।
ops-denied = আপনার এটি করার অনুমতি নেই।
ops-hash-conflict = পড়ার পর ফাইলটি ডিস্কে বদলে গেছে; এটি আবার পড়ুন এবং পুনরায় চেষ্টা করুন।
ops-check-failed = বাহ্যিক ভ্যালিডেটর প্রার্থীকে প্রত্যাখ্যান করেছে।
ops-invalid-model = ওই কনফিগারেশন বৈধ নয়।
ops-no-service = এই মডিউল এই হোস্টে কোনো সার্ভিস নিয়ন্ত্রণ করে না, তাই এটি রিস্টার্ট করা যায় না।
ops-no-target = এই মডিউল এই হোস্টে কোনো ফাইল পরিচালনা করে না।
ops-privsep-failed = সুবিধাপ্রাপ্ত হেল্পার অনুরোধ প্রত্যাখ্যান করেছে বা সম্পন্ন করতে পারেনি।
ops-service-failed = সার্ভিসের কাজ সম্পন্ন হয়নি।
ops-unknown-module = এই বিল্ডে ওই নামে কোনো মডিউল নেই।
ops-unsupported = এটি এই বিল্ডে সমর্থিত নয়।
ops-commit-pending = আরেকটি commit-confirm উইন্ডো ইতিমধ্যেই অপেক্ষমাণ।
ops-update-running = একটি আপডেট ইতিমধ্যেই চলছে; এটি শেষ হওয়া পর্যন্ত অপেক্ষা করুন, তারপর চলমান সংস্করণ দেখুন।
ops-update-tag-invalid = এটি কোনো রিলিজ সংস্করণ নয়; এটি দেখতে v1.2.3-এর মতো হতে হবে।
ops-update-not-newer = ওই রিলিজ চলমান সংস্করণের চেয়ে নতুন নয়; কিছুই শুরু করা হয়নি।
ops-no-backup = commit-confirm-এর জন্য সংরক্ষিত ব্যাকআপ লাগে; কিছুই বদলানো হয়নি।
ops-arm-failed-restored = commit-confirm সক্রিয় করা যায়নি, তাই পরিবর্তনটি পূর্বাবস্থায় ফেরানো হয়েছে; আগের বিষয়বস্তু ফিরে এসেছে।
ops-arm-failed-unrestored = commit-confirm সক্রিয় করা যায়নি এবং পরিবর্তনটি পূর্বাবস্থায় ফেরানো যায়নি; নতুন বিষয়বস্তু এখনও ডিস্কে আছে। এখনই আগের ব্যাকআপ পুনরুদ্ধার করুন।
ops-target-missing = পরিচালিত ফাইলটি নেই; এটি তৈরি করুন (এর প্যাকেজ ইনস্টল করুন বা হাতে তৈরি করুন), তারপর আবার চেষ্টা করুন।
web-api-unexpected-outcome = অপারেশন সম্পন্ন হয়েছে কিন্তু তার ফলাফল প্রদর্শন করা যায়নি।
web-auth-ambiguous-credentials = সেশন কুকি অথবা বেয়ারার টোকেন পাঠান, দুটো একসঙ্গে নয়।
web-auth-argon2-params = কনফিগার করা argon2 প্যারামিটার ব্যবহারযোগ্য নয়।
web-auth-busy = অনেক বেশি সাইন-ইন চলছে; একটু অপেক্ষা করে আবার চেষ্টা করুন।
web-auth-csrf-rejected = এই অনুরোধ তার ক্রস-সাইট যাচাই পাস করেনি; পেজ রিলোড করে আবার চেষ্টা করুন।
web-auth-entropy-unavailable = সিস্টেমের র‍্যান্ডম নম্বর জেনারেটর ব্যর্থ হয়েছে, তাই কোনো ক্রেডেনশিয়াল ইস্যু করা যায়নি।
web-auth-hash-failed = পাসওয়ার্ডের হ্যাশ তৈরি করা যায়নি।
web-auth-invalid-credentials = ব্যবহারকারীর নাম, পাসওয়ার্ড বা কোড সঠিক ছিল না।
web-auth-password-change-required = অন্য কিছু করার আগে আপনার পাসওয়ার্ড বদলান।
web-auth-step-up-required = এটি করতে আপনার পাসওয়ার্ড আবার দিন।
web-auth-password-too-long = পাসওয়ার্ডে সর্বোচ্চ ১২৮টি অক্ষর থাকতে পারে।
web-auth-password-too-short = পাসওয়ার্ডে কমপক্ষে ১২টি অক্ষর থাকতে হবে।
web-auth-password-unchanged = নতুন পাসওয়ার্ড বর্তমান পাসওয়ার্ড থেকে আলাদা হতে হবে।
web-auth-rate-limited = অনেক বেশি চেষ্টা হয়েছে; একটু অপেক্ষা করে আবার চেষ্টা করুন।
web-auth-session-limit = অনেক বেশি সেশন খোলা আছে; একটির মেয়াদ শেষ হওয়া পর্যন্ত অপেক্ষা করে আবার সাইন ইন করুন।
web-auth-store-malformed = এই হোস্টের একটি ক্রেডেনশিয়াল ফাইল বৈধ নয়।
web-auth-store-unreadable = এই হোস্টের একটি ক্রেডেনশিয়াল ফাইল পড়া যায়নি।
web-auth-store-unwritable = এই হোস্টের একটি ক্রেডেনশিয়াল ফাইল লেখার জন্য প্রস্তুত করা যায়নি।
web-auth-store-write-failed = এই হোস্টের একটি ক্রেডেনশিয়াল ফাইল লেখা যায়নি।
web-auth-token-limit = এই হোস্টে ইতিমধ্যেই api টোকেনের সর্বোচ্চ সংখ্যা আছে।
web-auth-token-label-invalid = টোকেন লেবেল ১ থেকে ৬৪টি মুদ্রণযোগ্য অক্ষরের, লাইন ব্রেক ছাড়া।
web-auth-token-expiry-invalid = টোকেনের মেয়াদ কমপক্ষে ১ সেকেন্ডের পূর্ণ সংখ্যা।
web-auth-token-totp-required = এই হোস্টে দ্বিতীয় ফ্যাক্টর লাগে। api টোকেন তৈরির আগে আপনার কোড দিয়ে সাইন ইন করুন।
web-auth-token-unknown = ওই api টোকেন নেই, বাতিল করা হয়েছে, অথবা মেয়াদোত্তীর্ণ হয়েছে।
web-auth-session-unknown = ওই সেশন নেই অথবা ইতিমধ্যে শেষ হয়েছে।
web-auth-totp-secret-invalid = ওই অথেন্টিকেটর সিক্রেট বৈধ base32 নয়।
web-auth-totp-enrolled = এই অ্যাকাউন্টে ইতিমধ্যে একটি দ্বিতীয় ফ্যাক্টর আছে। নতুন যোগ করার আগে এটি বন্ধ করুন।
web-auth-totp-not-enrolled = এই অ্যাকাউন্টে বন্ধ করার মতো কোনো দ্বিতীয় ফ্যাক্টর নেই।
web-auth-totp-no-pending = কোনো নতুন অথেন্টিকেটর কোডের অপেক্ষায় নেই। আবার শুরু করুন।
web-auth-totp-required = এই হোস্টে দ্বিতীয় ফ্যাক্টর বাধ্যতামূলক, তাই এখানে এটি বন্ধ করা যায় না।
web-auth-unauthenticated = এটি করতে সাইন ইন করুন।
web-auth-user-exists = ওই নামে একজন ব্যবহারকারী ইতিমধ্যে আছেন।
web-auth-user-name-invalid = ওই ব্যবহারকারীর নাম ব্যবহারযোগ্য নয়; `a-z`, `0-9`, `.`, `_` বা `-` থেকে ১ থেকে ৩২টি অক্ষর ব্যবহার করুন, যা একটি অক্ষর বা অঙ্ক দিয়ে শুরু হবে।
web-auth-user-unknown = ওই নামে কোনো ব্যবহারকারী নেই।
web-cert-renew-not-acme = নবায়নের জন্য detent.toml-এ `tls.bootstrap = "acme"` লাগে।
web-cert-renew-unavailable = acme ক্লায়েন্ট নবায়নের অনুরোধ পায়নি; পরে আবার চেষ্টা করুন।
web-denied-scope = এই ক্রেডেনশিয়ালে ওই কাজের জন্য প্রয়োজনীয় স্কোপ নেই।
web-engine-busy = অনেক বেশি অপারেশন অপেক্ষায় আছে; একটু পরে আবার চেষ্টা করুন।
web-engine-stopped = অপারেশন ইঞ্জিন আর চলছে না; সার্ভিস ফিরে এলে আবার চেষ্টা করুন।
web-update-not-checked = এই হোস্টে এখনও কোনো আপডেট যাচাই চলেনি; root হিসেবে `detent update --check` চালান।
web-request-malformed = অনুরোধের বডি এই এন্ডপয়েন্ট যে গঠন আশা করে তার নয়।
web-request-too-deep = অনুরোধের বডি অতিরিক্ত গভীরভাবে নেস্ট করা।

## Sign in
login-title = সাইন ইন
login-panel-label = সেশন
login-username-label = ব্যবহারকারীর নাম
login-password-label = পাসওয়ার্ড
password-reveal = পাসওয়ার্ড দেখান
login-totp-label = অথেন্টিকেটর কোড
login-totp-description = এই অ্যাকাউন্টের জন্য নিবন্ধিত অথেন্টিকেটর থেকে ছয় অঙ্কের কোড।
login-totp-reveal = অথেন্টিকেটর কোড ব্যবহার করুন
login-submit = সাইন ইন
login-submitting = সাইন ইন হচ্ছে
login-retry-after = অনেক বেশি চেষ্টা হয়েছে; {$seconds} সেকেন্ড অপেক্ষা করে আবার চেষ্টা করুন।

## Change password
password-change-title = আপনার পাসওয়ার্ড বদলান
password-change-panel-label = পাসওয়ার্ড
password-change-intro = অন্য কিছু করার আগে এই অ্যাকাউন্টকে একটি নতুন পাসওয়ার্ড সেট করতে হবে।
password-change-current-label = বর্তমান পাসওয়ার্ড
password-change-new-label = নতুন পাসওয়ার্ড
password-change-new-description = ১২ থেকে ১২৮টি অক্ষর; যেকোনো অক্ষর অনুমোদিত।
password-change-confirm-label = নতুন পাসওয়ার্ড নিশ্চিত করুন
password-change-mismatch = নতুন পাসওয়ার্ড দুটি একই নয়।
password-change-submit = পাসওয়ার্ড বদলান
password-change-submitting = পাসওয়ার্ড বদলানো হচ্ছে

## Sign-in notices
notices-heading = আপনার আগের সাইন-ইন ({$time}) থেকে পরিবর্তন:
notices-failed = তারপর থেকে প্রত্যাখ্যাত সাইন-ইন প্রচেষ্টা: {$count}
notices-password-changed = পাসওয়ার্ড পরিবর্তন করা হয়েছে
notices-totp-enabled = দ্বিতীয় ফ্যাক্টর চালু করা হয়েছে
notices-totp-disabled = দ্বিতীয় ফ্যাক্টর বন্ধ করা হয়েছে
notices-token-issued = API টোকেন ইস্যু করা হয়েছে
notices-token-revoked = API টোকেন বাতিল করা হয়েছে
notices-source-cli = কমান্ড লাইন
notices-source-session = কনসোল
notices-item = {$change}, {$time} ({$source})
notices-dismiss = বন্ধ করুন

## Session and scope
auth-checking = এই সেশন যাচাই করা হচ্ছে
auth-sign-out = সাইন আউট
scope-gate-read-only = এই সেশনে কেবল পড়ার অ্যাক্সেস আছে; এটি এই হোস্টে কিছুই বদলাতে পারে না।
scope-gate-signed-out = এই হোস্টে কিছু বদলাতে সাইন ইন করুন।

## Navigation
nav-label = বিভাগ
nav-dashboard = ড্যাশবোর্ড
nav-modules = মডিউল
nav-services = সার্ভিস
nav-backups = ব্যাকআপ
nav-audit = অডিট
nav-certificates = সার্টিফিকেট
nav-settings = সেটিংস

## Routed pages
page-dashboard-title = ড্যাশবোর্ড
page-modules-title = মডিউল
page-module-detail-title = মডিউল {$module}
page-services-title = সার্ভিস
page-backups-title = ব্যাকআপ
page-audit-title = অডিট লগ
page-certificates-title = সার্টিফিকেট
page-settings-title = সেটিংস
page-not-found-title = এমন কোনো পেজ নেই
page-not-found-body = ওই ঠিকানা এই কনসোলের কোনো কিছুর নাম নয়।
page-not-found-home = ড্যাশবোর্ডে যান

## Settings: the second factor (TOTP)
totp-panel-label = দ্বিতীয় ফ্যাক্টর
totp-loading = দ্বিতীয় ফ্যাক্টরের অবস্থা পড়া হচ্ছে।
totp-status-off = দ্বিতীয় ফ্যাক্টর বন্ধ। সাইন-ইন শুধু পাসওয়ার্ড চায়।
totp-status-on = দ্বিতীয় ফ্যাক্টর চালু। প্রতিটি সাইন-ইন আপনার অথেন্টিকেটর থেকে একটি কোড চায়।
totp-required-note = এই হোস্টে দ্বিতীয় ফ্যাক্টর বাধ্যতামূলক, তাই এখানে এটি বন্ধ করা যায় না।
totp-password-label = বর্তমান পাসওয়ার্ড
totp-code-label = অথেন্টিকেটর কোড
totp-code-description = আপনার অথেন্টিকেটরের ছয়টি অঙ্ক।
totp-enable-form-label = দ্বিতীয় ফ্যাক্টর চালু করুন
totp-enable-submit = চালু করুন
totp-enable-submitting = পাসওয়ার্ড যাচাই করা হচ্ছে
totp-scan-intro = আপনার অথেন্টিকেটর অ্যাপ দিয়ে এই কোডটি স্ক্যান করুন, অথবা কী হাতে টাইপ করুন। তারপর এটি যে কোড দেখায় তা লিখুন।
totp-qr-label = নতুন অথেন্টিকেটর কী সহ কিউআর কোড
totp-key-label = কী
totp-expiry-note = এই কী {$minutes} মিনিট একটি কোডের অপেক্ষা করে, এবং শুধু একবার দেখানো হয়।
totp-confirm-form-label = নতুন কী নিশ্চিত করুন
totp-confirm-submit = নিশ্চিত করুন
totp-confirm-submitting = নিশ্চিত করা হচ্ছে
totp-cancel = বাতিল
totp-disable-form-label = দ্বিতীয় ফ্যাক্টর বন্ধ করুন
totp-disable-submit = বন্ধ করুন
totp-disable-submitting = বন্ধ করা হচ্ছে
totp-enabled-notice = দ্বিতীয় ফ্যাক্টর চালু। পরের বার একটি কোড দিয়ে সাইন ইন করুন।
totp-disabled-notice = দ্বিতীয় ফ্যাক্টর বন্ধ।

## Settings: active sessions
sessions-panel-label = সক্রিয় সেশন
sessions-intro = এই অ্যাকাউন্টে সাইন ইন করা প্রতিটি ব্রাউজার। যেগুলো আপনি চেনেন না সেগুলো শেষ করুন।
sessions-loading = সক্রিয় সেশন পড়া হচ্ছে।
sessions-caption = এই অ্যাকাউন্টের সেশন
sessions-col-created = সাইন ইন
sessions-col-last-seen = সর্বশেষ সক্রিয়
sessions-col-expires = মেয়াদ শেষ হবে
sessions-col-totp = দ্বিতীয় ফ্যাক্টর
sessions-col-actions = কাজ
sessions-expires-minutes = {$minutes} মিনিট
sessions-totp-yes = হ্যাঁ
sessions-totp-no = না
sessions-current = এই সেশন
sessions-end = শেষ করুন
sessions-end-label = {$time} এ সাইন ইন করা সেশন শেষ করুন
sessions-end-others = অন্য সব সেশন শেষ করুন
sessions-confirm-one-title = এই সেশন শেষ করবেন?
sessions-confirm-one-body = {$time} এ সাইন ইন করা ব্রাউজার সঙ্গে সঙ্গে সাইন আউট হয়।
sessions-confirm-others-title = অন্য সব সেশন শেষ করবেন?
sessions-confirm-others-body = এই অ্যাকাউন্টে সাইন ইন করা অন্য প্রতিটি ব্রাউজার সঙ্গে সঙ্গে সাইন আউট হয়। এই সেশন থাকে।
sessions-confirm-cancel = বাতিল
sessions-ended-one = সেশন শেষ হয়েছে।
sessions-ended-others = শেষ করা অন্য সেশন: {$count}

## Settings: API tokens
tokens-panel-label = api টোকেন
tokens-intro = টোকেন দিয়ে একটি স্ক্রিপ্ট সেশন ছাড়াই api ব্যবহার করতে পারে। এটি পড়া, অথবা পড়া ও লেখার অনুমতি দেয়।
tokens-loading = api টোকেন পড়া হচ্ছে।
tokens-caption = এই হোস্টের api টোকেন
tokens-empty = এখনও কোনো api টোকেন নেই।
tokens-col-label = লেবেল
tokens-col-scope = পরিসর
tokens-col-created = তৈরি
tokens-col-expires = মেয়াদ শেষ
tokens-col-actions = কাজ
tokens-scope-read = পড়া
tokens-scope-write = পড়া ও লেখা
tokens-expires-never = কখনও না
tokens-expired = মেয়াদ শেষ হয়েছে
tokens-revoke = বাতিল করুন
tokens-revoke-label = টোকেন {$label} বাতিল করুন
tokens-create-form-label = একটি api টোকেন তৈরি করুন
tokens-label-label = লেবেল
tokens-label-description = ১ থেকে ৬৪টি মুদ্রণযোগ্য অক্ষর।
tokens-scope-label = পরিসর
tokens-expiry-label = মেয়াদ শেষ (দিন পরে)
tokens-expiry-description = মেয়াদহীন টোকেনের জন্য খালি রাখুন।
tokens-create-submit = টোকেন তৈরি করুন
tokens-create-submitting = তৈরি হচ্ছে
tokens-secret-region = নতুন api টোকেন
tokens-secret-label = টোকেন {$label}
tokens-secret-note = শুধু একবার দেখানো হয়। এখনই কপি করুন: হোস্ট শুধু একটি হ্যাশ রাখে এবং আবার দেখাতে পারে না।
tokens-secret-copy = কপি করুন
tokens-secret-copied = কপি হয়েছে।
tokens-secret-done = সম্পন্ন
tokens-revoked-notice = টোকেন বাতিল করা হয়েছে।
tokens-confirm-title = এই টোকেন বাতিল করবেন?
tokens-confirm-body = টোকেন {$label} সঙ্গে সঙ্গে কাজ করা বন্ধ করে।
tokens-confirm-cancel = বাতিল

## Step-up: the password again before a change to the host
step-up-title = আপনার পাসওয়ার্ড আবার দিন
step-up-intro = এই পরিবর্তনের জন্য আপনার পাসওয়ার্ড আবার লাগবে। এরপর পাঁচ মিনিট আর চাওয়া হবে না।
step-up-form-label = আপনার পাসওয়ার্ড নিশ্চিত করুন
step-up-submit = নিশ্চিত করুন
step-up-submitting = যাচাই হচ্ছে
step-up-cancel = বাতিল

## Pending commit
pending-commit-message = একটি কনফিগারেশন পরিবর্তন নিশ্চিতকরণের অপেক্ষায় আছে; এই উইন্ডো বন্ধ হলে এটি নিজে থেকেই রোলব্যাক হয়ে যায়।
pending-commit-countdown-label = নিশ্চিত করার জন্য অবশিষ্ট সময়
pending-commit-confirm = পরিবর্তন নিশ্চিত করুন
pending-commit-confirming = নিশ্চিত করা হচ্ছে…

## Shared page states
## Every section is a query away from its data, so loading, failure and "this
## host has none of these" are shared rather than re-worded per page.
state-loading = লোড হচ্ছে
state-unknown = অজানা
value-no = না
value-yes = হ্যাঁ

## Dashboard
dashboard-host-panel = হোস্ট
dashboard-host-hostname = হোস্টনেম
dashboard-host-os = অপারেটিং সিস্টেম
dashboard-host-init = init সিস্টেম
dashboard-host-distro = ডিস্ট্রিবিউশন
dashboard-host-ram = মেমরি
dashboard-host-network-backend = নেটওয়ার্ক ব্যাকএন্ড
dashboard-host-resolver-backend = রিজলভার ব্যাকএন্ড
dashboard-host-notes = শনাক্তকরণ টীকা
dashboard-cert-panel = সার্টিফিকেট
dashboard-cert-fingerprint = ফিংগারপ্রিন্ট
dashboard-cert-expires = মেয়াদ শেষ
dashboard-cert-lifetime-used = ব্যবহৃত মেয়াদ
dashboard-cert-expired = মেয়াদ শেষ হয়ে গেছে; এই সার্টিফিকেট বদলান।
dashboard-cert-expiring-soon = ৩০ দিনের মধ্যে মেয়াদ শেষ হবে; নবায়নের পরিকল্পনা করুন।
dashboard-cert-half = সার্টিফিকেটের মেয়াদের অর্ধেক ব্যবহৃত হয়েছে; নবায়ন নির্ধারিত আছে।
dashboard-cert-quarter = সার্টিফিকেটের মেয়াদের তিন-চতুর্থাংশ ব্যবহৃত হয়েছে; শীঘ্রই নবায়ন করুন।
cert-renew-panel = নবায়ন
cert-renew-now = এখনই নবায়ন করুন
cert-renew-requested = নবায়নের অনুরোধ করা হয়েছে। CA ইস্যু করলেই নতুন সার্টিফিকেট ইনস্টল হবে।
dashboard-modules-panel = মডিউল
dashboard-modules-count = {$count ->
    [one] {$count}টি মডিউল এই বিল্ডে কম্পাইল করা আছে।
   *[other] {$count}টি মডিউল এই বিল্ডে কম্পাইল করা আছে।
}
dashboard-audit-panel = সাম্প্রতিক কার্যকলাপ
dashboard-view-all = সব দেখুন
dashboard-update-panel = আপডেট
dashboard-update-current = চলমান সংস্করণ
dashboard-update-published = প্রকাশিত
dashboard-update-up-to-date = এই বিল্ডের জন্য কোনো নতুন রিলিজ দেওয়া হচ্ছে না।
dashboard-update-available = এই বিল্ডের জন্য রিলিজ {$tag} পাওয়া যাচ্ছে।
dashboard-update-security = এই রিলিজ নিরাপত্তা আপডেট হিসেবে চিহ্নিত; এটি এজ গেট এড়িয়ে যায়।
dashboard-update-install = {$tag} ইনস্টল করুন
dashboard-update-confirm-title = এই আপডেট ইনস্টল করবেন?
dashboard-update-confirm-body = এটি ব্যাকগ্রাউন্ডে {$tag} ইনস্টল করা শুরু করে। ইনস্টল হলে detent সার্ভিস রিস্টার্ট হয় এবং পেজের সংযোগ বিচ্ছিন্ন হয়ে আবার যুক্ত হতে পারে; রিস্টার্ট করা সার্ভিস সুস্থ না থাকলে আপডেট রোলব্যাক হয়ে যায়।
dashboard-update-confirm-action = ইনস্টল করুন
dashboard-update-confirm-cancel = বাতিল করুন
dashboard-update-started = {$version}-এ আপডেট ব্যাকগ্রাউন্ডে শুরু হয়েছে। ইনস্টল হলে সার্ভিস রিস্টার্ট হয় এবং সুস্থ না থাকলে রোলব্যাক হয়; ফলাফল চলমান সংস্করণে দেখা যায়।

## Modules
modules-panel-label = ইনস্টল করা মডিউল
modules-col-module = মডিউল
modules-col-targets = ফাইল
modules-col-services = সার্ভিস
modules-col-commit-confirm = commit-confirm
modules-commit-confirm-required = আবশ্যক
modules-commit-confirm-not-required = আবশ্যক নয়
modules-empty = এই বিল্ডে কোনো মডিউল কম্পাইল করা নেই।
modules-none = কিছু নেই

## One module
module-about-panel = মডিউল
module-configuration-panel = কনফিগারেশন
module-upstream-label = আপস্ট্রিম অনুসরণ করে
module-targets-label = ফাইল
module-services-label = সার্ভিস
module-current-hash-label = ডিস্কে ডাইজেস্ট
module-security-notes-label = নিরাপত্তা টীকা
module-model-missing = এই মডিউলের ফাইল এই হোস্টে এখনও নেই। নিচের ফর্ম মডিউলের নিজস্ব ডিফল্ট থেকে শুরু হয়, এবং প্রয়োগ করলে ফাইলটি তৈরি হয়।
module-action-validate = যাচাই করুন
module-action-plan = পরিকল্পনা
module-action-apply = প্রয়োগ করুন
module-action-discard = সম্পাদনা বাতিল করুন
module-busy = কাজ চলছে
module-validate-clean = এই কনফিগারেশন এই হোস্টের চালানো প্রতিটি যাচাই পাস করেছে।
module-plan-title = পরিকল্পিত পরিবর্তন
module-plan-no-change = এই কনফিগারেশন ডিস্কে যা আছে তার সঙ্গে মেলে; প্রয়োগ করার কিছু নেই।
module-plan-diff-label = diff
module-plan-checks-label = আপস্ট্রিম যাচাই
module-plan-check-passed = উত্তীর্ণ
module-plan-check-failed = ব্যর্থ
module-plan-check-exit = exit {$code}
module-plan-services-label = এতে যে সার্ভিস প্রভাবিত হবে
module-plan-apply = এই পরিবর্তন প্রয়োগ করুন
module-apply-title = এই পরিবর্তন প্রয়োগ করবেন?
module-apply-body = এটি এই হোস্টে {$path} লেখে। আগে বর্তমান বিষয়বস্তুর ব্যাকআপ নেওয়া হয়।
module-apply-commit-confirm = এই মডিউল অ্যাডমিনিস্ট্রেটরকে বাইরে আটকে দিতে পারে, তাই পরিবর্তনটি একটি commit-confirm উইন্ডো সক্রিয় করে: সময়সীমার আগে নিশ্চিত না করলে এটি নিজে থেকেই রোলব্যাক হয়ে যায়।
module-apply-service-label = এরপর
module-apply-service-none = সার্ভিস যেমন আছে তেমন রাখুন
module-apply-cancel = বাতিল করুন
module-applied = পরিবর্তনটি {$path}-এ লেখা হয়েছে।
module-applied-created = {$path} ছিল না এবং তৈরি করা হয়েছে।
module-mounts-off = নতুন fstab এন্ট্রি মাউন্ট করা হয়নি ([mounts] activate_new_entries বন্ধ); সেগুলো পরবর্তী বুট বা মাউন্টে কার্যকর হয়।
module-mounts-error = কোনো মাউন্ট ইউনিট চালু হয়নি: {$reason}
module-mounts-none = মাউন্ট করার মতো কোনো নতুন fstab এন্ট্রি নেই।
module-mounts-units = নতুন fstab এন্ট্রির মাউন্ট ইউনিট:
module-mount-state-mounted = মাউন্ট হয়েছে
module-mount-state-already-mounted = আগে থেকেই মাউন্ট করা
module-mount-state-pending = এখনও মাউন্ট হচ্ছে
module-mount-state-failed = ব্যর্থ
module-mount-state-protected = প্রত্যাখ্যাত: সুরক্ষিত পাথ
module-mount-state-stopped = আনমাউন্ট হয়েছে
module-cancel = বাতিল করুন

## Services
services-panel-label = সার্ভিস
services-col-module = মডিউল
services-col-unit = ইউনিট
services-col-state = অবস্থা
services-col-enabled = বুটে
services-col-since = থেকে
services-col-actions = কাজ
services-state-active = সক্রিয়
services-state-inactive = নিষ্ক্রিয়
services-state-failed = ব্যর্থ
services-state-activating = চালু হচ্ছে
services-state-deactivating = বন্ধ হচ্ছে
services-state-unknown = অজানা
services-action-restart = রিস্টার্ট
services-action-reload = রিলোড
services-action-start = চালু করুন
services-action-stop = বন্ধ করুন
services-acted = {$unit}: {$detail}
services-empty = এই বিল্ডের কোনো মডিউল এই হোস্টে কোনো সার্ভিস নিয়ন্ত্রণ করে না।
services-confirm-title = {$unit}: {$action}?
services-confirm-body = এটি চলমান সার্ভিসে তাৎক্ষণিকভাবে কাজ করে।
services-confirm-cancel = বাতিল করুন

## Backups
backups-col-name = ব্যাকআপ
backups-col-created = নেওয়া হয়েছে
backups-col-size = আকার
backups-col-digest = ডাইজেস্ট
backups-col-actions = কাজ
backups-action-restore = পুনরুদ্ধার করুন
backups-confirm-title = এই ব্যাকআপ পুনরুদ্ধার করবেন?
backups-confirm-body = এটি {$target}-কে সংরক্ষিত কপি দিয়ে প্রতিস্থাপন করে। আগে বর্তমান বিষয়বস্তুর ব্যাকআপ নেওয়া হয়।
backups-confirm-cancel = বাতিল করুন
backups-restored = ব্যাকআপ পুনরুদ্ধার করা হয়েছে।
backups-empty = এই মডিউলের এখনও কিছুই ব্যাকআপ নেওয়া হয়নি।
backups-module-panel = {$module} ব্যাকআপ

## Audit log
audit-panel-label = অডিট লগ
audit-col-when = কখন
audit-col-who = কলার
audit-col-how = ক্রেডেনশিয়াল
audit-col-op = অপারেশন
audit-col-module = মডিউল
audit-col-result = ফলাফল
audit-filter-module-label = মডিউল
audit-filter-who-label = কলার
audit-filter-limit-label = সারি
audit-filter-apply = ফিল্টার করুন
audit-filter-clear = মুছুন
audit-empty = এই হোস্টে এখনও কিছুই রেকর্ড করা হয়নি।
audit-result-ok = ঠিক
audit-result-denied = প্রত্যাখ্যাত
audit-result-error = ব্যর্থ
audit-identity-local-user = স্থানীয় ব্যবহারকারী
audit-identity-session = সেশন
audit-identity-token = api টোকেন
audit-op-list-modules = মডিউল তালিকাভুক্ত করুন
audit-op-get-module = মডিউল পড়ুন
audit-op-validate = যাচাই করুন
audit-op-plan = পরিকল্পনা
audit-op-apply = প্রয়োগ করুন
audit-op-confirm-commit = কমিট নিশ্চিত করুন
audit-op-rollback-commit = কমিট রোলব্যাক করুন
audit-op-list-backups = ব্যাকআপ তালিকাভুক্ত করুন
audit-op-restore = ব্যাকআপ পুনরুদ্ধার করুন
audit-op-service-status = সার্ভিসের অবস্থা পড়ুন
audit-op-service-action = সার্ভিসে কাজ করুন
audit-op-host-profile = হোস্ট প্রোফাইল পড়ুন
audit-op-audit-query = অডিট লগ পড়ুন
audit-op-cert-status = সার্টিফিকেটের অবস্থা পড়ুন
audit-op-update-status = আপডেটের অবস্থা পড়ুন
audit-op-cert-renew = সার্টিফিকেট নবায়ন করুন
audit-op-update-apply = আপডেট ইনস্টল করুন
## Schema-driven module forms
## Chrome the form engine (web/src/forms) renders around a module's schema.
## Field captions come from the schema's own property names, and a field's
## tooltip and recommendation are Fluent ids in the *module's* locale file, not
## here — a missing one degrades to no tooltip and is never rendered raw.
forms-advanced-toggle = উন্নত
forms-badge-security-high = উচ্চ নিরাপত্তা প্রভাব
forms-badge-deprecated = {$version}-এ অপ্রচলিত
forms-diagnostic-at-field = {$field}: {$message}
forms-diagnostic-unknown = এই হোস্ট এমন একটি যাচাইয়ের ফলাফল জানিয়েছে যার কোনো বিবরণ এই বিল্ডে নেই ({$id})।
forms-item-add-caption = যোগ
forms-item-move-down-caption = নিচে
forms-item-move-up-caption = ওপরে
forms-item-remove-caption = মুছুন
forms-list-empty = এখানে এখনও কিছু নেই।
forms-option-none = কিছু নেই
forms-row-add = যোগ: {$field}-এ নতুন সারি
forms-row-label = সারি {$index}
forms-row-move-down = নিচে: {$field}-এর সারি {$index}
forms-row-move-up = ওপরে: {$field}-এর সারি {$index}
forms-row-remove = মুছুন: {$field}-এর সারি {$index}
forms-tag-add = যোগ: {$field}-এ নতুন আইটেম
forms-tag-item = {$field}-এর আইটেম {$index}
forms-tag-move-down = নিচে: {$field}-এর আইটেম {$index}
forms-tag-move-up = ওপরে: {$field}-এর আইটেম {$index}
forms-tag-remove = মুছুন: {$field}-এর আইটেম {$index}
forms-unsupported-note = এই বিল্ড এই মান সম্পাদনা করতে পারে না। এটি যেভাবে সংরক্ষিত আছে সেভাবেই দেখানো হয়েছে এবং অপরিবর্তিত রাখা হয়েছে।
forms-version-unsupported = {$service} {$since} লাগে, ইনস্টল করা {$installed}

## Form validation
## Mirrors the schema constraints for immediate feedback. The server is the
## authority: a clean pass here is not a promise that apply will succeed.
forms-error-enum = তালিকাভুক্ত মানগুলোর একটি বেছে নিন।
forms-error-format-ip = এটি বৈধ ip ঠিকানা নয়।
forms-error-integer = একটি পূর্ণসংখ্যা ব্যবহার করুন।
forms-error-max-length = সর্বোচ্চ {$max}টি অক্ষর ব্যবহার করুন।
forms-error-maximum = {$max} বা তার কম ব্যবহার করুন।
forms-error-min-length = কমপক্ষে {$min}টি অক্ষর ব্যবহার করুন।
forms-error-minimum = {$min} বা তার বেশি ব্যবহার করুন।
forms-error-pattern = এই মান এই ফিল্ড যে রূপ গ্রহণ করে তার সঙ্গে মেলে না।
forms-error-required = এই ফিল্ড আবশ্যক।
forms-error-type = এই মান এই ফিল্ড যে ধরনের মান ধারণ করে তা নয়।
