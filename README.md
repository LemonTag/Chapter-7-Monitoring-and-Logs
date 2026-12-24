# Chapter-7-Monitoring-and-Logs


## Scenario
2 to 3 sentences. What was the situation and what question did the investigation answer? Frame it like a work ticket, not homework.
The task was to investigate with an odd activity. The job is is to weite a KQL quries that surface the anomaly and reconstruct what happen.

## Environment
One list: platform, services, tools, access level. Honest framing: "live multi-user Azure training tenant, Reader access."
| Component | Details |
|---|---|
| Platform | Microsoft Azure |
| Environment | Live multi-user training tenant |
| Compute | Azure Function App |
| Identity | Microsoft Entra ID |
| Secrets | Azure Key Vault |
| Networking | Private Endpoint |
| Access Level | Reader |
| language | KQL | 

## Investigation
The core. Numbered steps IN YOUR OWN WORDS: what you looked at, what you found, what you concluded at each step. 6 to 12 screenshots of meaningful moments (portal views, query results, before/after).


### Stop 1 - Orient
**objective**  Get familiar with the Log Analytics workspace and locate the initial investigation notes for ticket SOC-1058.

**Investigation**
- Opened the rg-madhat-lab-chap7 resource group and located the law-madhat-lab-chap7 Log Analytics workspace.
- Opened the workspace and navigated to Logs.
- Set the time range to July 19–20, 2026, around midnight to narrow down the relevant events.
- Used the KQL global search operator to search all available tables for the ticket number SOC-1058.
- Reviewed the returned records to locate the handoff notes left by the previous shift.
``` search "SOC-1050" ```

**Finding:**
The global search returned records containing the SOC-1058 ticket reference. This gave me an entry point into the investigation and helped identify where to look for additional information about the suspicious account. 

**Screenshot - Ticket SOC-1050**
<img width="832" height="360" alt="Screenshot 2026-12-23 161933" src="https://github.com/user-attachments/assets/bd1319f1-caee-473a-aeb3-21a0ac5e2100" />


### Stop 2 - : KQL Hunt
**Objective** Examine the failed sign-ins

**Investigation** 
- Finding sign-in failures
- find the one user account
- used KQL to find the one account

**Finding**
Found the user with the most failed Signins using this code 
``` LabSigninLogs_CL
| where TimeGenerated > ago(730d)
| where ResultType_d != 0
| summarize FailedSignins = count() by UserPrincipalName_s
| sort by FailedSignins desc
| take 10 
```

<img width="289" height="323" alt="Screenshot 2026-12-23 184151" src="https://github.com/user-attachments/assets/39276f41-bee9-49c8-8a77-c65ee161e05c" />

After that it was looking for the suspicious user in the data
```LabSigninLogs_CL
| where TimeGenerated > ago(730d)
| where UserPrincipalName_s == "the_upn_from_above"
| project TimeGenerated, ResultType_d, IPAddress_s, AppDisplayName_s
| sort by TimeGenerated asc
```
<img width="529" height="458" alt="Screenshot 2026-12-23 184858" src="https://github.com/user-attachments/assets/47a3a868-772e-467e-8d85-2052b6f935b1" />

I then added the ```UserAgent_s``` in the code to look at who is the user agent. 
<img width="767" height="452" alt="Screenshot 2026-12-23 185428" src="https://github.com/user-attachments/assets/a2c08d1f-05c2-47af-8d0f-61f024775c5d" />

### Stop 3 - Gap Check
I then went into logs and I turned all the Azure Activity I deleted the code that I didn't need and left me with 
``` 
AzureActivity
| project TimeGenerated, Caller, OperationName, ActivityStatus, _ResourceId
```
I then added the code to narrow down the search
```
| where TimeGenerated > ago(730d)
| where OperationNameValue endswith "diagnosticsettings/delete"
| project TimeGenerated, Caller, OperationName, ActivityStatus, _ResourceId

```
Finally the resource field was examined to identify the deleted setting 

<img width="947" height="413" alt="Screenshot 2026-12-23 193754" src="https://github.com/user-attachments/assets/47ece381-cb9f-4f01-bdf4-decd96783b2b" />


### Stop 4 -  Alert Gap

The rule found all the failed sign in and showed how many sign in there were

<img width="332" height="103" alt="image" src="https://github.com/user-attachments/assets/76987def-1045-497a-9b3c-a6b24f064016" />



### Stop 5 - Visualizing the Anomaly
Went into the workbooks 
<img width="958" height="478" alt="Screenshot 2026-12-24 144741" src="https://github.com/user-attachments/assets/b85e8753-f13b-445a-8cad-5e4e4c5d6f53" />


Found the large spike of failed attempts 
<img width="959" height="476" alt="Screenshot 2026-12-24 145054" src="https://github.com/user-attachments/assets/5911aa63-bea3-4616-92de-bd0ed84de39e" />



## What broke / what surprised me
The most credible section in the document. Dead ends, wrong guesses, the thing that took an hour. Employers know real work is messy. This section separates you from certificate collectors.





## Findings and recommendations
What you determined, plus 2 or 3 recommendations as if you were reporting to the resource owner.

## What I learned
3 to 5 bullets. At least one technical, one "what I'd do differently."



HOW TO WRITE IT: THE HUNT, THEN THE GAP

THE TICKET: Quote the handoff you were given in two sentences. An account is misbehaving, somewhere in this workspace, with almost no context. Set the scenario as this is what a real ticket actually looks like.



THE HUNT: Two short sections. How you oriented in a workspace you did not know, then how you narrowed to the one account. Describe the outlier pattern in concept. This is the "I can read logs" half, so keep it confident and specific about method.



THE GAP: Two findings, both detection failures. One resource had its logging disabled, which is a recognized defense-evasion technique (MITRE ATT&CK T1685: Defense Impairment), not a mistake per se. And the alert that covered this pattern was tuned so high the burst never tripped it. Present both as gaps in the monitoring, each with the impact: with that logging off, a defender loses visibility into who is reaching the data and how.



WHAT I WOULD DO: Four lines of remediation and this is what makes it a defender's report. Re-enable the logging and say plainly that doing so does not retroactively recover the logs that are missing: lesson 7.3 covers why, since a diagnostic setting only applies to new events. Enforce it with Azure Policy so every storage account gets its diagnostic setting deployed automatically and a missing one shows up as non-compliant instead of silently dark. Add an activity log alert on diagnostic-setting deletes, because that operation is a high-signal event worth paging someone on. Retune the sign-in alert with lesson 7.4's tools, narrowing its scope instead of leaning on one blanket threshold, and keep a workbook as the backup so a human can see a spike the rule missed. Ending on the fix is how these play out in real SOCs.



THE SIGN-OFF: One line. You oriented, hunted, found the evasion, exposed the detection gap and confirmed it on a dashboard. That is the general flow of a real monitoring investigation and now you'll have it in your repo.
