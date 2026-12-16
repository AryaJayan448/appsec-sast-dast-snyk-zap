# Secure-Code Remediation Examples (Java)

The fixes recommended for each finding, based on the OWASP Security Knowledge Framework (SKF). Each one is the **secure pattern** to adopt.

---

## SQL injection (S1, D2–D4): CWE-89

```java
// JDBC: prepared statement
String query = "SELECT * FROM users WHERE username = ? AND password_hash = ?";
PreparedStatement pstmt = connection.prepareStatement(query);
pstmt.setString(1, username);
pstmt.setString(2, passwordHash);
ResultSet rs = pstmt.executeQuery();

// Validate type before use
if (!userId.matches("^\\d+$")) {
    throw new IllegalArgumentException("Invalid ID format");
}
PreparedStatement byId = connection.prepareStatement("SELECT * FROM users WHERE id = ?");
byId.setInt(1, Integer.parseInt(userId));
```

```java
// Hibernate: named parameters, never string concatenation
Query query = session.createQuery("from User where username = :username");
query.setParameter("username", username);
User user = (User) query.uniqueResult();
```

## Command injection (S3): CWE-78

```java
// Validate against a strict pattern, then use a native API instead of a shell
if (!Pattern.matches("[a-zA-Z0-9._-]+", userInput)) {
    throw new IllegalArgumentException("Invalid filename format");
}
File directory = new File("/data");
File[] matchingFiles = directory.listFiles((dir, name) -> name.equals(userInput));
```

## XML external entities (S4): CWE-611

```java
DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
factory.setXIncludeAware(false);
factory.setExpandEntityReferences(false);
DocumentBuilder builder = factory.newDocumentBuilder();
```

## Cross-site scripting (S2, D6): CWE-79

```java
// HTML context: encode output
String safeInput = ESAPI.encoder().encodeForHTML(userInput);
out.println("<div>" + safeInput + "</div>");

// JSON responses: build with a JSON library, never by string concatenation
JSONObject json = new JSONObject();
json.put("data", userInput);
response.setContentType("application/json");
response.getWriter().write(json.toString());
```

```javascript
// Client side: insert as text, not HTML
document.getElementById("output").textContent = responseData.data;
```

## Insecure deserialization (S5): CWE-502

```java
// Prefer JSON bound to a concrete type, with polymorphic typing disabled
ObjectMapper mapper = new ObjectMapper();
mapper.deactivateDefaultTyping();
MyObject obj = mapper.readValue(jsonString, MyObject.class);
```

## Path traversal (S6, D1): CWE-22

```java
String filename = request.getParameter("filename");
if (filename.contains("../") || filename.contains("..\\")) {
    throw new SecurityException("Path traversal attempt detected");
}
File base = new File("/app/documents/");
File file = new File(base, filename);
if (!file.getCanonicalPath().startsWith(base.getCanonicalPath() + File.separator)) {
    throw new SecurityException("Path traversal attempt detected");
}
FileInputStream fis = new FileInputStream(file);
```

## Hard-coded credentials (S7): CWE-798

```java
String dbUser = System.getenv("DB_USER");
String dbPassword = System.getenv("DB_PASSWORD");
Connection conn = DriverManager.getConnection(dbUrl, dbUser, dbPassword);
```

## Weak cryptography (S8): CWE-327

```java
String passwordHash = BCrypt.hashpw(password, BCrypt.gensalt(12));
boolean matched = BCrypt.checkpw(inputPassword, storedHash);
```

## Open redirect (S9): CWE-601

```java
List<String> allowedDomains = Arrays.asList("example.com", "trusted-domain.com");
String host = new URL(redirectUrl).getHost();
if (!allowedDomains.contains(host)) {
    redirectUrl = "/default-landing-page";
}
response.sendRedirect(redirectUrl);
```

## Insufficient authentication (S10): CWE-287

```java
if (isAccountLocked(username)) {
    throw new SecurityException("Account is locked due to multiple failed attempts");
}
boolean isAuthenticated = verifyPassword(password, storedPasswordHash); // constant-time hash compare
if (!isAuthenticated) {
    incrementFailedAttempts(username);
    if (getFailedAttempts(username) >= MAX_ATTEMPTS) {
        lockAccount(username);
    }
}
```

## Unrestricted file upload (S11): CWE-434

```java
Set<String> allowedExtensions = Set.of("jpg", "png", "pdf", "docx");
String extension = FilenameUtils.getExtension(fileItem.getName()).toLowerCase();
if (!allowedExtensions.contains(extension)) {
    throw new SecurityException("File type not allowed");
}
String contentType = tika.detect(fileItem.getInputStream());   // check real content, not the name
Set<String> allowedContentTypes = Set.of("image/jpeg", "image/png", "application/pdf",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document");
if (!allowedContentTypes.contains(contentType)) {
    throw new SecurityException("File content type not allowed");
}
String safeFileName = UUID.randomUUID() + "." + extension;     // never trust the client filename
fileItem.write(new File(uploadDir, safeFileName));
```

## CSRF (S12): CWE-352

```html
<form action="/transfer" method="post">
  <input type="hidden" name="csrf_token" value="${csrfToken}" />
  <input type="text" name="amount" />
  <input type="text" name="destination" />
  <input type="submit" value="Transfer" />
</form>
```

```java
String submittedToken = request.getParameter("csrf_token");
if (!csrfTokenService.validateToken(session, submittedToken)) {
    throw new SecurityException("CSRF token validation failed");
}
```

## Vulnerable JS library (D5): CVE-2021-23358

```html
<!-- Upgrade underscore.js and pin it with Subresource Integrity -->
<script src="https://cdnjs.cloudflare.com/ajax/libs/underscore.js/1.13.6/underscore-min.js"
        integrity="sha512-<hash-from-cdnjs>" crossorigin="anonymous" referrerpolicy="no-referrer"></script>
```
