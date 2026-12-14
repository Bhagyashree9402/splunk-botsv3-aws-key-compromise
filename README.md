# BOTS v3 Investigation: Compromised AWS IAM Key (web_admin)

**Author:** Bhagyashree (CompTIA Security+, CySA+, ISC2 CC, Splunk Core Certified Power User)
**Tools:** Splunk Enterprise, SPL
**Dataset:** Splunk Boss of the SOC v3 (BOTS v3): https://github.com/splunk/botsv3
**Main data source:** `aws:cloudtrail`, plus `stream:smtp` and `osquery:results`
**Completed:** December 2026

> This is a lab investigation of a public training dataset about a fictional company ("Frothly"). Access key IDs are partly redacted. Account IDs, case numbers, repository links and email addresses are left out or blurred on purpose.

---

## 1. Summary

In AWS CloudTrail, the IAM user `web_admin` was used from four IP addresses (Beijing, Atlanta, Ashburn and Paris) within about 12 minutes on 2018-08-20, with no MFA.

The user's long-term access key was used from Ashburn to get temporary session credentials. Those credentials were then used from Beijing for 637 events, including 576 failed attempts to launch EC2 instances. The long-term key was also used to try to create a user and new access keys, and those attempts were denied.

According to an automated AWS security email, the key and its secret had been publicly exposed in a file in a company GitHub repository. The key was set to Inactive about 20 minutes after it was first misused.

I found no successful server launches or user creation by this account. The activity is consistent with someone using a leaked key to explore the account. CloudTrail alone does not prove that the attacker got the key from GitHub, or who the attacker was.

**Confidence:** High that the credentials were misused by someone other than a normal user. Medium that the leak came from the GitHub repository (this rests on AWS's notice, which I did not verify myself).

---

## 2. Environment Setup

- Splunk Enterprise (free trial) on macOS
- BOTS v3 pre-indexed dataset extracted into the Splunk apps folder, loaded as index `botsv3`
- Time range for all searches: All time
- Total events: 1,944,092 across 107 sourcetypes. CloudTrail events: 6,571

```
index=botsv3 earliest=0 | stats count by sourcetype | sort - count
```

![data loaded](screenshots/01-data-loaded.png)

All times below are as displayed in Splunk on 2018-08-20.

---

## 3. Investigation Question

Is there suspicious activity in the Frothly AWS account? If so, who is behind it, what did they try to do, and how did it end?

---

## 4. Investigation Steps

### Step 1: Who is active in the AWS account?

**Goal:** Find out which IAM users are generating CloudTrail activity.

**Query:**
```
index=botsv3 sourcetype=aws:cloudtrail | stats count by userIdentity.userName | sort - count
```

**Result:** Four IAM users appear: `splunk_access` (4,091 events), `web_admin` (646), `bstoll` (615) and `btun` (73). Together they make up 5,425 of the 6,571 events. The other 1,146 events have no username.

**Meaning:** `splunk_access` produces about 62% of all activity and looks like an automated service account (confirmed in Step 4). The events with no username are probably service-initiated actions, such as AWS Auto Scaling (Step 8).

![users](screenshots/02-users.png)

### Step 2: What actions are being taken?

**Goal:** See what kinds of actions happen in the account.

**Query:**
```
index=botsv3 sourcetype=aws:cloudtrail | stats count by eventName | sort - count
```

**Result:** There are 113 event types. The most common is `DescribeConfigRuleEvaluationStatus` with 1,798 events. `RunInstances` has 582 events.

**Meaning:** `DescribeConfigRuleEvaluationStatus` is a read-only compliance check, so I treat it as routine. `RunInstances` launches new servers, which costs money and is something attackers try, so I checked who called it and whether it worked.

![events](screenshots/03-events1.png)

### Step 3: What is failing?

**Goal:** Find out which actions fail and who is making them.

**Query:**
```
index=botsv3 sourcetype=aws:cloudtrail errorCode=* | stats count by userIdentity.userName, eventName, errorCode | sort - count
```

**Result:** `web_admin` made 576 failed `RunInstances` calls: 280 `InstanceLimitExceeded`, 185 `UnauthorizedOperation`, 104 `Unsupported` and 7 `InsufficientInstanceCapacity`. It also had failed `CreateDefaultVpc`, `DescribeInstances` and `DescribeKeyPairs` calls (15 each), plus failed `ListAccessKeys` (2) and `CreateAccessKey` (1). Page 2 adds one failed `CreateUser`, `DeleteAccessKey`, `GetUser` and `ListBuckets` (all `AccessDenied`), and one `DescribeAccountAttributes` (`UnauthorizedOperation`). `splunk_access` and `bstoll` had only harmless `NoSuch...` errors (for example `NoSuchCORSConfiguration`), which I treat as noise.

**Meaning:** Nearly all the meaningful failures come from `web_admin`. Only 185 of the failed launches were permission denials. The rest failed because of limits or capacity. The attempts to create users and keys were real permission denials.

![errors](screenshots/04-errors.png)
![errors page 2](screenshots/04b-errors-page2.png)

### Step 4: Where is the activity coming from?

**Goal:** Check which IP addresses each user connects from.

**Query:**
```
index=botsv3 sourcetype=aws:cloudtrail | stats count by sourceIPAddress, userIdentity.userName | sort - count
```

**Result:** `splunk_access` uses one stable IP plus `lambda.amazonaws.com`, which fits an automated account. `btun` uses several addresses in one `68.133.x.x` range. `bstoll` mostly uses one IP. `web_admin` appears from `139.198.18.205` (637 events), `35.153.154.221`, `82.102.18.111` and `209.107.196.112`.

**Meaning:** Most users have a stable pattern. `web_admin` uses four unrelated IPs, which is unusual and worth investigating.

![ips](screenshots/05-ips.png)

### Step 5: What did web_admin do, and did it work?

**Goal:** Separate successful from failed actions for `web_admin`, by IP.

**Query:**
```
index=botsv3 sourcetype=aws:cloudtrail userIdentity.userName=web_admin | eval status=if(isnull(errorCode),"success","failed") | stats count by sourceIPAddress, eventName, status | sort - count
```

**Result:** From `139.198.18.205`: 576 failed `RunInstances`, plus failed `CreateDefaultVpc`, `DescribeInstances`, `DescribeKeyPairs` and `ListBuckets`. The only successes were `GetCallerIdentity` (15 from this IP, 1 from `35.153.154.221`) and one `GetSessionToken`. From `35.153.154.221`: failed `CreateUser`, `CreateAccessKey`, `DeleteAccessKey` and `ListAccessKeys`. From `82.102.18.111`: failed `GetUser` and `DescribeAccountAttributes`.

**Meaning:** The account could identify itself and get a session token, but nearly everything else failed or was denied.

![web_admin status](screenshots/06-web-admin-status.png)

### Step 6: When was each IP active?

**Goal:** Build a timeline of the activity.

**Query:**
```
index=botsv3 sourcetype=aws:cloudtrail userIdentity.userName=web_admin | stats earliest(_time) as first, latest(_time) as last by sourceIPAddress | convert ctime(first) ctime(last)
```

**Result:** All four IPs were active between 02:16:12 and 02:28:54.

**Meaning:** One account used from four locations in about 12 minutes is a strong anomaly.

![timeline](screenshots/07-web-admin-timeline.png)

### Step 7: Was MFA used?

**Goal:** Check whether multi-factor authentication protected these requests.

**Query:**
```
index=botsv3 sourcetype=aws:cloudtrail userIdentity.userName=web_admin | stats count by userIdentity.sessionContext.attributes.mfaAuthenticated
```

**Result:** 637 events show `mfaAuthenticated=false`. The other 9 events have no value for this field.

**Meaning:** None of the requests used MFA. The 9 events without the field are direct calls with the long-term key (Step 10).

![mfa](screenshots/08-mfa.png)

### Step 8: Did web_admin launch any servers?

**Goal:** Check whether any `RunInstances` call succeeded, and who made it.

**Query:**
```
index=botsv3 sourcetype=aws:cloudtrail eventName=RunInstances NOT errorCode=* | table _time, userIdentity.userName, sourceIPAddress
```

**Result:** 6 successful launches, all from `autoscaling.amazonaws.com` with no username.

**Meaning:** The successful launches were AWS Auto Scaling doing normal work. `web_admin` had no successful launches (576 failed + 6 Auto Scaling = 582 total).

![successful launches](screenshots/09-successful-launches.png)

### Step 9: Where are the IPs located?

**Goal:** Check where the four IPs are registered.

**Query:**
```
index=botsv3 sourcetype=aws:cloudtrail userIdentity.userName=web_admin | stats count by sourceIPAddress | iplocation sourceIPAddress | table sourceIPAddress, Country, City, count
```

**Result:** `139.198.18.205` is Beijing, China (637 events). `35.153.154.221` is Ashburn, US (6). `209.107.196.112` is Atlanta, US (1). `82.102.18.111` is Paris, France (2).

**Meaning:** Four locations in about 12 minutes is an "impossible travel" pattern, so these are separate machines using the same credentials. IP geolocation is approximate, and Ashburn is a major AWS data-center location, so that IP may be a cloud server. I did not check IP ownership with a whois lookup.

![geolocation](screenshots/11-ip-geolocation.png)

### Step 10: The 9 events without MFA data

**Goal:** Understand the 9 events that are missing the MFA field.

**Query:**
```
index=botsv3 sourcetype=aws:cloudtrail userIdentity.userName=web_admin NOT userIdentity.sessionContext.attributes.mfaAuthenticated=* | table _time, eventName, sourceIPAddress, userIdentity.type, userIdentity.accessKeyId
```

**Result:** All 9 use the same long-term access key (`AKIA...PXUPA`, type `IAMUser`) from three IPs: Ashburn (6 events at 02:16:12), Atlanta (1 at 02:16:18) and Paris (2 at 02:27). Six calls happened in the same second from Ashburn.

**Meaning:** These are direct calls with the long-term key, not with temporary credentials. Six calls in one second suggests a script or tool, though that is my inference.

![no mfa events](screenshots/10-no-mfa-events.png)

### Step 11: How are the two access keys connected?

**Goal:** Connect the long-term key to the temporary credentials.

**Queries:**
```
index=botsv3 sourcetype=aws:cloudtrail userIdentity.userName=web_admin | stats count by userIdentity.accessKeyId
```
```
index=botsv3 sourcetype=aws:cloudtrail eventName=GetSessionToken userIdentity.userName=web_admin | table _time, sourceIPAddress, responseElements.credentials.accessKeyId
```
```
index=botsv3 sourcetype=aws:cloudtrail userIdentity.userName=web_admin | stats count by sourceIPAddress, userIdentity.accessKeyId
```

**Result:** Two keys appear: the long-term key `AKIA...PXUPA` (9 events) and a temporary key `ASIA...JBJQA` (637 events). The `GetSessionToken` call at 02:16:12 from Ashburn returned the `ASIA...JBJQA` key. All 637 events from Beijing used that temporary key. The Ashburn, Atlanta and Paris events used only the long-term key.

**Meaning:** The long-term key was used from Ashburn to create temporary credentials, which were then used from Beijing. The long-term key is the root of the problem, because it keeps working until someone revokes it.

![access keys](screenshots/12-access-keys.png)
![session token](screenshots/13-session-token-credentials.png)
![ip by key](screenshots/14-ip-by-key.png)

### Step 12: Does the long-term key appear anywhere else?

**Goal:** Look for other places the key shows up, which might show how it was exposed and how the company responded.

**Queries** (replace the placeholder with the full key ID when running them):
```
index=botsv3 "AKIA...PXUPA" | stats count by sourcetype
```
```
index=botsv3 "AKIA...PXUPA" NOT sourcetype=aws:cloudtrail | sort _time | table _time, sourcetype, host, source
```
```
index=botsv3 sourcetype=aws:cloudtrail eventName=UpdateAccessKey "AKIA...PXUPA" | table _time, userIdentity.userName, requestParameters.userName, requestParameters.status, errorCode
```

**Result:** The key text appears in 15 events: 10 in CloudTrail, 1 in `aws:description`, 3 in `osquery:results` and 1 in `stream:smtp`.

- **Email (`stream:smtp`, about 02:16:55):** An automated AWS security email to `bstoll`'s company mailbox. It says the `web_admin` key and secret were publicly available in a file in a company GitHub repository. It also says AWS temporarily limited the account's ability to create some resources.
- **Endpoint (`osquery:results`, 3 events from 02:30:53 to 02:35:01):** All three record the same process, `aws_ir key-compromise` run against the key with the plugin `disableaccess_key`. The key text appears only because it is typed in the command line.
- **CloudTrail (02:36:12):** `bstoll` called `UpdateAccessKey` on the `web_admin` key and set its status to Inactive. The call succeeded (no error code). It came from a console sign-in session (user agent `signin.amazonaws.com`) that was created at 02:35:27, about 26 seconds after the last `aws_ir` command. That session did not use MFA.
- **Inventory (`aws:description`, 02:08:02):** An IAM user inventory that lists the key. This is normal and not misuse.

**Meaning:** About 40 seconds after the first misuse, AWS told the company the key was exposed on GitHub. The company ran an incident-response tool against the key starting at 02:30:53, and the key was set to Inactive at 02:36:12, about 20 minutes after first use and after the last `web_admin` event (02:28:54). The `UpdateAccessKey` call appears to have been made through the AWS console and not by the command-line tool, so I treat the two as separate response actions. I cannot tell from this data why the tool was run three times.

![other sourcetypes](screenshots/15-key-other-sourcetypes.png)
![non-cloudtrail events](screenshots/15b-non-cloudtrail-events.png)
![smtp event](screenshots/16-smtp-event.png)
![osquery events](screenshots/16b-osquery-events.png)
![bstoll event](screenshots/17-bstoll-updateaccesskey.png)

---

## 5. Timeline of Events

All times are as displayed by Splunk on 2018-08-20.

| Time | Source | Event | Why it matters |
|---|---|---|---|
| 02:08:02 | `aws:description` | IAM inventory lists the long-term key | Normal inventory, not misuse |
| 02:16:12 | CloudTrail, Ashburn | Long-term key: identity check, `GetSessionToken`, failed `CreateUser`, `CreateAccessKey`, `DeleteAccessKey`, `ListAccessKeys` | First misuse; attempts to create credentials |
| 02:16:14 | CloudTrail, Beijing | Temporary credentials start being used (637 events, no MFA) | Main activity begins, including 576 failed `RunInstances` |
| 02:16:18 | CloudTrail, Atlanta | `ListAccessKeys` with the long-term key | Third IP within seconds |
| about 02:16:55 | `stream:smtp` | AWS emails `bstoll`: key and secret exposed publicly in a company GitHub repository | Likely source of the leak (per AWS) |
| 02:27:06 | CloudTrail, Paris | `GetUser`, `DescribeAccountAttributes` | Fourth IP, account reconnaissance |
| 02:28:54 | CloudTrail, Beijing | Last `web_admin` event | End of the activity |
| 02:30:53 to 02:35:01 | `osquery:results` | `aws_ir key-compromise` run three times against the key | Incident response begins |
| 02:35:27 | CloudTrail | `bstoll` console session created (no MFA) | Session used to deactivate the key |
| 02:36:12 | CloudTrail | `bstoll` sets the key to Inactive | Key deactivated about 20 minutes after first use |

---

## 6. Findings and Conclusion

- **What happened:** The long-term key for `web_admin` was used from Ashburn to obtain temporary credentials. These were used from Beijing without MFA to try to launch servers and run discovery. The long-term key was also used from Atlanta and Paris.
- **Evidence:** Four IPs in four locations within 12 minutes; no MFA on 637 events; the `GetSessionToken` output matches the temporary key used from Beijing; attempts to create a user and new access keys; an AWS notice that the key was publicly exposed.
- **What did not happen:** No successful server launches by `web_admin`. No successful user or key creation.
- **How it ended:** The company ran an incident-response tool and set the key to Inactive about 20 minutes after first use.
- **Limits of this analysis:** I used CloudTrail, an email event and process events. IP locations are approximate and I did not verify IP ownership. I did not open the GitHub repository, so the exposure rests on AWS's notice. I cannot identify who was behind the activity. AWS also says deactivating a key is not enough on its own, so a full response would review the account for unauthorized resources and users.

**Recommended response:** Delete and rotate the `web_admin` key, revoke active sessions, require MFA for this user, remove the credentials from the repository and its history, enable secret scanning on company repositories, and review the account for any resources or users created without approval.

---

## 7. Detection Ideas

These are drafts. I have not tested them against a baseline of normal activity, so thresholds would need tuning.

**Alert 1: one user, many IPs, many failures**
```
index=botsv3 sourcetype=aws:cloudtrail | bin _time span=15m | stats dc(sourceIPAddress) as ip_count, count(eval(isnotnull(errorCode))) as failures by _time, userIdentity.userName | where ip_count>=3 AND failures>=10
```
- **Trigger:** one IAM user with 3 or more distinct IPs and 10 or more failed API calls in 15 minutes.
- **False positives:** VPN users and automation that retries failed calls.
- **Response:** disable the key, review recent activity and rotate credentials.

**Alert 2: one user in several countries**
```
index=botsv3 sourcetype=aws:cloudtrail | iplocation sourceIPAddress | bin _time span=30m | stats dc(Country) as countries by _time, userIdentity.userName | where countries>=2
```
- **Trigger:** one IAM user active from 2 or more countries within 30 minutes.
- **False positives:** VPN users and traveling staff.

---

## 8. MITRE ATT&CK Mapping

| Finding | Technique | ID |
|---|---|---|
| Leaked or misused IAM credentials | Valid Accounts: Cloud Accounts | T1078.004 |
| Identity and account checks | Account Discovery: Cloud Account | T1087.004 |
| Instance, key pair and bucket discovery | Cloud Infrastructure Discovery | T1580 |
| Failed `CreateUser` | Create Account: Cloud Account (attempted) | T1136.003 |
| Failed `CreateAccessKey` | Account Manipulation: Additional Cloud Credentials (attempted) | T1098.001 |

---

## 9. What I Learned

- Reading the raw event matters. I expected the `osquery` hits to show how the key leaked, but the command line showed they were part of the response instead.
- My first read of the data was wrong in places and the next query corrected it. For example, the 6 successful `RunInstances` calls were AWS Auto Scaling, not `web_admin`.
- Separating noise from signal saves time: the `NoSuch...` errors were harmless, while one user with four IPs and no MFA was not.
- Two details matter when describing a case: which events are confirmed in the logs, and which are my inference. I tried to label both.
- The person responding also signed in without MFA, which shows MFA gaps can exist on both sides of an incident.
- Next time I would look up IP ownership with whois and review the repository access history if that data were available.

---

## 10. Future Work

- Check whether the `InstanceLimitExceeded` failures began after AWS limited the account, using the first and last time of each `RunInstances` error code.
- Look for activity by `web_admin`'s key in other regions or log sources.
- Run the detection queries against a longer baseline to tune the thresholds.

---

## 11. Resources

- Splunk BOTS v3 dataset: https://github.com/splunk/botsv3
- Splunk SPL documentation
- MITRE ATT&CK for Enterprise
