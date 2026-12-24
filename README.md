# Chapter 7 – Monitoring and Logs
## SOC Investigation Report – SOC-1058

### Scenario

The Security Operations Center (SOC) received a ticket reporting unusual activity from an account within the Azure environment. The objective was to investigate the suspicious sign-in activity using KQL, identify the account responsible, and determine whether any monitoring controls had been disabled or failed to detect the activity.

### The Ticket – SOC-1058

> An account is misbehaving somewhere in this Log Analytics workspace. There is very little information about the activity, and the previous shift has left a handoff note. Investigate the available logs, identify the suspicious activity, and determine what happened.

### Environment

| Component | Details |
|---|---|
| Platform | Microsoft Azure |
| Environment | Live, simulated multi-user training tenant |
| Logging | Azure Log Analytics |
| Compute | Azure Function App |
| Identity | Microsoft Entra ID |
| Secrets | Azure Key Vault |
| Networking | Private Endpoint |
| Access Level | Reader / Log Analytics Reader |
| Query Language | Kusto Query Language (KQL) |

---

## Investigation

### Stop 1 – Orient: Understanding the Workspace

**Objective:** Become familiar with the Log Analytics workspace and locate the initial investigation notes for ticket SOC-1058.

**Investigation:**

1. Opened the `rg-madhat-lab-chap7` resource group.
2. Located the `law-madhat-lab-chap7` Log Analytics workspace.
3. Opened the workspace and navigated to the Logs blade.
4. Set the time range to include July 19, 2026.
5. Used the KQL `search` operator to search across all available tables for the ticket reference.

**KQL Query:**

```kql
search "SOC-1058"
```

**Finding:**

The search returned a record containing the SOC-1058 ticket reference. This record contained the handoff information left by the previous shift.

This gave me a starting point for the investigation and helped establish that the primary concern was unusual sign-in activity from a user account.

**Screenshot Evidence:** Ticket SOC-1058 handoff record.

---

### Stop 2 – KQL Hunt: Identifying the Suspicious Account

**Objective:** Examine failed sign-ins, identify the account with unusual authentication activity, and investigate whether a successful sign-in followed the failures.

**Investigation:**

I started by examining the custom `LabSigninLogs_CL` table, which contained the sign-in activity collected for the training environment.

Rather than manually reviewing every sign-in record, I used KQL to count failed sign-ins by user account and sort the results from highest to lowest.

**KQL Query – Finding the Accounts with the Most Failed Sign-ins:**

```kql
LabSigninLogs_CL
| where TimeGenerated > ago(730d)
| where ResultType_d != 0
| summarize FailedSignins = count() by UserPrincipalName_s
| sort by FailedSignins desc
| take 10
```

**Finding:**

The query ranked user accounts by their number of failed sign-in attempts. The account at the top of the results stood out from the rest and became the primary account for further investigation.

I then ran a second query to examine the sign-in history for that specific account.

**KQL Query – Investigating the Suspicious User:**

```kql
LabSigninLogs_CL
| where TimeGenerated > ago(730d)
| where UserPrincipalName_s == "the_upn_from_above"
| project TimeGenerated, ResultType_d, IPAddress_s, AppDisplayName_s
| sort by TimeGenerated asc
```

**Finding:**

The results showed repeated failed authentication attempts associated with the same account. I also found a successful sign-in following the failed attempts.

Most of the failed attempts returned error code `50126`, indicating an invalid username or password.

The successful sign-in was particularly important because it showed that the activity did not consist entirely of unsuccessful login attempts.

I added the `UserAgent_s` field to the query to examine what browser or client the successful sign-in reported using.

**Additional field:**

```kql
UserAgent_s
```

**Finding:**

The successful sign-in contained a User-Agent value that provided another detail to investigate. The lab instructed me to examine what browser the successful sign-in claimed to be using and use that record to identify the hunt flag.

**Screenshot Evidence:**
- Failed sign-ins ranked by user.
- Suspicious account's sign-in history.
- Successful sign-in and User-Agent information.

---

### Stop 3 – Gap Check: Finding the Missing Logs

**Objective:** Determine whether the resources involved in the investigation were collecting the necessary security logs.

**Investigation:**

After identifying the suspicious account, the next step was to determine whether there was enough logging information available to investigate what happened after the successful sign-in.

I opened the `stmadhatlabchap7` storage account and checked its Diagnostic settings blade.

I discovered that no diagnostic settings were currently configured.

This meant the storage account was not sending its StorageRead, StorageWrite, and StorageDelete activity logs to the Log Analytics workspace.

I then investigated Azure Activity logs to determine whether someone had previously deleted the diagnostic setting.

**Initial KQL Query:**

```kql
AzureActivity
| project TimeGenerated, Caller, OperationName, ActivityStatus, _ResourceId
```

I narrowed the results to diagnostic-setting deletion operations.

**KQL Query – Finding Diagnostic Setting Deletions:**

```kql
AzureActivity
| where TimeGenerated > ago(730d)
| where OperationNameValue endswith "diagnosticsettings/delete"
| project TimeGenerated, Caller, OperationName, ActivityStatus, _ResourceId
```

**Finding:**

The Azure Activity logs revealed a deletion operation involving the storage account's diagnostic settings.

This established that logging had previously been configured and was subsequently removed.

The important discovery was that disabling the diagnostic setting did not erase the management activity that recorded its deletion. Azure Activity logs still provided evidence that the monitoring configuration had been changed.

However, the missing diagnostic setting created a significant visibility gap.

Without StorageRead, StorageWrite, and StorageDelete logs, security analysts would have reduced visibility into:

- Who accessed or downloaded files from the storage account.
- Whether files were uploaded, modified, or deleted.
- Which IP addresses accessed the storage account.
- How the stored data was accessed.

This is consistent with defense impairment: disabling security logging can make suspicious activity harder to investigate.

**Screenshot Evidence:** Azure Activity query showing the diagnostic-setting deletion.

---

### Stop 4 – Alert Gap: Why Was Nobody Notified?

**Objective:** Determine why the suspicious sign-in activity was not detected by the existing automated alert.

**Investigation:**

After identifying the suspicious sign-in pattern, I investigated the `alert-failed-signins` alert rule in the `rg-madhat-lab-chap7` resource group.

I opened the alert rule and reviewed its condition and KQL query.

The purpose was to compare the alert's configured threshold against the number of failed sign-ins identified during the investigation.

**Finding:**

The alert rule was configured to trigger only when failed sign-ins exceeded a specific `FailedCount` threshold within an hour.

The threshold was set too high to detect the suspicious burst of failed sign-ins found in Stop 2.

As a result, the activity was present in the logs and could be identified through a manual KQL investigation, but the automated alert did not trigger.

This revealed a second monitoring gap: collecting security data is not enough if the detection rules are not configured to recognize the activity.

**Alert threshold:** [Insert the actual FailedCount threshold from the alert rule.]

**Screenshot Evidence:** Alert rule condition and configured threshold.

---

### Stop 5 – Visualizing the Anomaly

**Objective:** Use an Azure Workbook to visualize the suspicious sign-in activity and confirm the anomaly.

**Investigation:**

I navigated back to the Log Analytics workspace and opened Monitoring > Workbooks.

I located and opened the `Sign-Ins Anomaly` workbook.

The workbook used KQL queries to visualize authentication results over time and compare suspicious activity against normal sign-in patterns.

**Finding:**

The workbook displayed a significant spike in failed sign-in attempts compared with the normal baseline activity.

This provided a visual confirmation of the anomaly discovered during the KQL investigation.

It also demonstrated why workbooks are useful alongside automated alerts. Even when an alert rule fails to trigger, analysts can use dashboards to identify unusual patterns in the collected data.

**Screenshot Evidence:**
- Sign-Ins Anomaly workbook.
- Chart displaying the spike in failed authentication attempts.

---

## What Broke / What Surprised Me

The most challenging part of this investigation was understanding the KQL queries and what each operator was doing.

At first, I had difficulty understanding how the different parts of a query worked together. I needed to spend additional time reading the code, understanding the filters, and figuring out how the results helped answer the investigation questions.

Another important discovery was that a resource could have its diagnostic settings deleted while the deletion itself remained visible in Azure Activity logs.

I also learned that having an alert configured does not automatically mean suspicious activity will be detected. The threshold matters. If it is set too high, an alert can miss activity that an analyst could otherwise identify by reviewing the logs.

---

## Findings and Recommendations

### Findings

The investigation identified three important findings:

1. **Suspicious authentication activity:** One user account showed an unusual concentration of failed sign-in attempts followed by a successful authentication. The successful sign-in provided additional information through its User-Agent field.

2. **Disabled storage logging:** The `stmadhatlabchap7` storage account had no diagnostic settings configured. Azure Activity logs showed that its diagnostic settings had previously been deleted. This removed visibility into storage read, write, and delete operations.

3. **Insufficient alert detection:** The `alert-failed-signins` rule had a threshold that was too high to detect the suspicious burst of failed sign-ins. The anomaly was visible in the logs but did not trigger the automated alert.

### Recommendations

**1. Restore diagnostic logging.**

Re-enable diagnostic settings on the storage account and send StorageRead, StorageWrite, and StorageDelete logs to the Log Analytics workspace.

This will restore visibility into future storage activity. However, re-enabling logging will not recover historical events that were never collected while logging was disabled.

**2. Enforce logging through Azure Policy.**

Implement an Azure Policy that automatically deploys the required diagnostic settings to storage accounts. Configure compliance monitoring so that storage accounts missing the required settings are identified as non-compliant.

This reduces the chance of a storage account silently operating without security logging.

**3. Create an alert for diagnostic-setting deletions.**

Configure an Azure Activity Log alert that detects diagnostic-setting deletion operations.

Because disabling logging can significantly affect an investigation, these operations should generate an immediate notification for the security team.

**4. Improve sign-in alert detection.**

Review and retune the `alert-failed-signins` rule. Use a more appropriate threshold and narrow the detection scope rather than relying on one blanket threshold for all users and activity.

Keep the Sign-Ins Anomaly workbook available as an additional monitoring method so analysts can identify suspicious spikes that automated alerts might miss.

---

## What I Learned

- I learned how to use KQL to search through Log Analytics tables, filter events, count failed sign-ins, and investigate suspicious user accounts.
- I learned how to identify unusual authentication patterns and examine a successful sign-in using additional information such as IP addresses and User-Agent values.
- I learned that deleting diagnostic settings can create a visibility gap and that Azure Activity logs can provide evidence of changes to monitoring configurations.
- I learned that an alert can fail to detect suspicious activity when its threshold is configured too high, even when the underlying events are being collected.
- I learned how Azure Workbooks can help visualize activity over time and provide another way to identify anomalies. Next time, I would break unfamiliar KQL queries into smaller parts and understand each operator before running the complete query.

---

## Sign-Off

Successfully oriented myself within an unfamiliar Log Analytics workspace, investigated suspicious authentication activity, identified disabled storage logging, uncovered an alert detection gap, and confirmed the anomaly through an Azure Workbook.
