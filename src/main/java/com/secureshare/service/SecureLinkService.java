//The service layer contains the business rules of your application.
package com.secureshare.service;

import com.secureshare.dto.*;
import com.secureshare.entity.*;
import com.secureshare.repository.*;



import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.data.domain.PageRequest;

import java.net.URI;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.List;
//"Create an instance of this class and manage it as a Spring bean."
@Service 
public class SecureLinkService {
    // we start with Secure random generator because your token is a secret that should be hard to guess.you dont want so to be able to predict (token1 ? token2 ? token3) the next token that will be generated.
    private static final SecureRandom RANDOM = new SecureRandom();
    //This gives your service access to the SecureLink database table.
private final SecureLinkRepository linkRepository;
private final UserRepository userRepository;
//Used to hash and later verify link passwords.
private final PasswordEncoder passwordEncoder; 
private final LinkAccessLogRepository logRepository;
//Constructor
public SecureLinkService(SecureLinkRepository linkRepository,
                         UserRepository userRepository,
                         PasswordEncoder passwordEncoder,
                         LinkAccessLogRepository logRepository) {
    this.linkRepository = linkRepository;
    this.userRepository = userRepository;
    this.passwordEncoder = passwordEncoder;
    this.logRepository = logRepository;
}
//Create a link now we arrive at the main method createLink. This method takes a CreateLinkRequest object and the email of the user who is creating the link. It returns a CreateLinkResponse object.
//All-or-Nothing Execution: Ensures all database operations inside an annotated method or class either commit together or roll back completely on failure. 
//If something goes wrong during the operation, Spring can roll back the transaction.
@Transactional
public LinkResponse create (String OwnerEmail, CreateLinkRequest req) {
    //Find the creator: you dont directly create the link yet , Does this authenticated user actually exist in my database?
    User creator = findUser(OwnerEmail);
//. Validate the URL: Before saving anything, you verify that the URL is valid.This is important because SecureShare should not blindly accept:
validateUrl(req.originalUrl());

//Build the SecureLink : You're using Lombok's builder to construct the entity.
SecureLink link = SecureLink.builder()

//Generate the token : This generates the random token that will identify the link
.token(generateUniqueToken())
//Store the original URL: .trim() removes unnecessary spaces:
.originalUrl(req.originalUrl().trim())
//Password protection if the user provided a password, you hash it and store it. If not, you store null.
//Does the user not provide a password? if passwordHash = null so the link is public 
.passwordHash(
    req.password() == null || req.password().isBlank()
        ? null
        : passwordEncoder.encode(req.password()))
        //Stores when the link should expire.
              .expiresAt(req.expiresAt())
              //Stores the maximum number of times the link can be accessed.
                .maxAccesses(req.maxAccesses())
                //Sets the link's status to ACTIVE, meaning it's currently usable.
                .status(LinkStatus.ACTIVE)
                //the link owner
                .createdBy(creator)
                //At this point you have a SecureLink Java object.
                .build();   // accessCount = 0 grâce à @Builder.Default

//saves the entity into PostgreSQL.
//converts the entity into your DTO.
        return LinkResponse.from(linkRepository.save(link));
    }

// This is the public access method of SecureShare.
// It runs every time someone tries to open a shared link (GET or POST /s/{token}).
//
// noRollbackFor: when we throw a ResponseStatusException (404, 410, 401...),
// Spring would normally cancel the whole transaction. We don't want that here,
// because before throwing we may have already:
//   - changed the link status to EXPIRED
//   - saved a row in link_access_logs (a failed attempt must stay in the journal)
@Transactional(noRollbackFor = {ResponseStatusException.class})
public String access(String token, String password, String ip, String userAgent) {

    // STEP 1 - Find the link from its public token.
    // The filter hides soft-deleted links: for the outside world they don't exist.
    // An unknown token is NOT logged: there is no link to attach the log row to.
    SecureLink link = linkRepository.findByToken(token)
            .filter(l -> l.getDeletedAt() == null)
            .orElseThrow(() -> new ResponseStatusException(
                    HttpStatus.NOT_FOUND, "Link not found"));

    // The current time is used twice: to check the expiration date
    // and to give registerAccess() the same reference moment.
    java.time.LocalDateTime now = java.time.LocalDateTime.now();

    // STEP 2 - Did the owner disable the link (PATCH /api/links/{id}/disable)?
    // 410 Gone = "this resource existed but is no longer available".
    if (link.getStatus() == LinkStatus.DISABLED) {
        logAccess(link, ip, userAgent, AccessResult.DISABLED);
        throw new ResponseStatusException(
                HttpStatus.GONE, "Link is no longer available");
    }

    // STEP 3 - Has the link expired?
    // Two conditions: an expiration date exists AND it is now or in the past.
    if (link.getExpiresAt() != null && !link.getExpiresAt().isAfter(now)) {

        // We also record the expiration in the database, so that the owner's
        // list shows EXPIRED and not a misleading ACTIVE.
        if (link.getStatus() == LinkStatus.ACTIVE) {
            link.setStatus(LinkStatus.EXPIRED);
            linkRepository.save(link);
        }

        logAccess(link, ip, userAgent, AccessResult.EXPIRED);
        throw new ResponseStatusException(HttpStatus.GONE, "Link has expired");
    }

    // STEP 4 - Password check, only if the link is protected.
    // It is done BEFORE consuming an access: a wrong password must not
    // count as a visit.
 
if (link.getPasswordHash() != null) {

    // Vérifier si les tentatives sont temporairement bloquées.
    if (isPasswordLocked(link)) {
        logAccess(
                link,
                ip,
                userAgent,
                AccessResult.RATE_LIMITED
        );

        throw new ResponseStatusException(
                HttpStatus.TOO_MANY_REQUESTS,
                "Too many incorrect password attempts. Try again in 15 minutes."
        );
    }

    if (password == null) {
        throw new ResponseStatusException(
                HttpStatus.UNAUTHORIZED,
                "Password required or incorrect"
        );
    }

    if (!passwordEncoder.matches(password, link.getPasswordHash())) {
        logAccess(
                link,
                ip,
                userAgent,
                AccessResult.WRONG_PASSWORD
        );

        throw new ResponseStatusException(
                HttpStatus.UNAUTHORIZED,
                "Password required or incorrect"
        );
    }
}


    // STEP 5 - Check the rules AND increment accessCount in ONE atomic SQL UPDATE.
    // It returns the number of modified rows: 1 = access granted, 0 = refused.
    // Doing it in a single statement prevents two simultaneous visitors from
    // both taking the last remaining access.
    // The other refusal causes (disabled, expired, deleted) were ruled out above,
    // so a 0 here means the maxAccesses limit has been reached.
    if (linkRepository.registerAccess(link.getId(), now) == 0) {
        logAccess(link, ip, userAgent, AccessResult.LIMIT_REACHED);
        throw new ResponseStatusException(
                HttpStatus.GONE, "Link is no longer available");
    }

    // STEP 6 - Everything is valid: log the success and give back the target URL.
    // The controller turns it into a 302 redirect (GET) or a JSON body (POST).
    logAccess(link, ip, userAgent, AccessResult.SUCCESS);
    return link.getOriginalUrl();
}





private boolean isPasswordLocked(SecureLink link) {
    LocalDateTime now = LocalDateTime.now();

    List<LinkAccessLog> failures =
            logRepository
                    .findByLinkAndResultOrderByAccessedAtDescIdDesc(
                            link,
                            AccessResult.WRONG_PASSWORD,
                            PageRequest.of(0, 5)
                    );

    // Il faut au moins 5 échecs enregistrés.
    if (failures.size() < 5) {
        return false;
    }

    // Le plus ancien des 5 derniers échecs doit dater
    // de moins de 10 minutes.
    LocalDateTime fifthFailure = failures.get(4).getAccessedAt();

    if (fifthFailure.isBefore(now.minusMinutes(10))) {
        return false;
    }

    // Le blocage dure 15 minutes à partir du dernier échec.
    LocalDateTime lockUntil =
            failures.get(0).getAccessedAt().plusMinutes(15);

    return lockUntil.isAfter(now);
}




// Saves one row in link_access_logs.
// It runs inside the transaction of access(), so thanks to noRollbackFor
// the row is kept even when access() ends with an exception.
private void logAccess(SecureLink link, String ip, String userAgent, AccessResult result) {
    logRepository.save(LinkAccessLog.builder()
            .link(link)
            .accessedAt(java.time.LocalDateTime.now())
            // The values are cut to the column sizes: the User-Agent header is sent
            // by the client and can be very long. Without this, the insert could
            // fail and break the access.
            .ipAddress(truncate(ip, 45))
            .userAgent(truncate(userAgent, 255))
            .result(result)
            .build());
}

// Returns the text unchanged if it fits, otherwise cuts it to max characters.
// null is allowed (some clients send no User-Agent).
private String truncate(String value, int max) {
    return value == null || value.length() <= max ? value : value.substring(0, max);
}

@Transactional(readOnly = true)
public List<AccessLogResponse> getLogs(Long id, String ownerEmail, int page, int size) {
    SecureLink link = findOwnedLink(id, ownerEmail);   // 404 si ce n'est pas ton lien

    int safePage = Math.max(page, 0);
    int safeSize = Math.min(Math.max(size, 1), 100);

    return logRepository
            .findByLinkOrderByAccessedAtDescIdDesc(link, PageRequest.of(safePage, safeSize))
            .stream()
            .map(AccessLogResponse::from)
            .toList();
}



    //This method retrieves the links belonging to one user.
@Transactional 
public List<LinkResponse> listMine (String ownerEmail) {
 User creator = findUser(ownerEmail);
        return linkRepository
        //So newest links appear first.
                .findByCreatedByAndDeletedAtIsNullOrderByCreatedAtDesc(creator)
                //.stream() allows you to process the list of links .
                .stream()
                //This converts each SecureLink entity into a LinkResponse DTO.
                .map(LinkResponse::from)
                .toList();
    }
    // get one link beloging to the authenticated user 
    //Get one specific SecureShare link, but only if it belongs to the logged-in user.
    //This method only reads data from the database.
    @Transactional (readOnly = true)
    //The ID of the link we want.and The email of the authenticated user.
    public LinkResponse getMine(Long id , String ownerEmail){
        //"Find link #15, but make sure it belongs to oumayma@gmail.com."
        SecureLink link = findOwnedLink(id,ownerEmail);
        //Convert entity to DTO
        return LinkResponse.from(link);
    }
    // Disable a link Temporarily make the link unusable without deleting it.
   // Disable a link
@Transactional
public LinkResponse disable(Long id, String ownerEmail) {
    // Find the link again ownership is checked first ,The actual behavior of a disabled link will later be enforced by your public link access endpoint.
    SecureLink link = findOwnedLink(id, ownerEmail);
//So this service method changes the state, while the access controller/service decides what that state means
    link.setStatus(LinkStatus.DISABLED);
//This updates PostgreSQL
    return LinkResponse.from(linkRepository.save(link));
}


// Re-enable a link
@Transactional
public LinkResponse enable(Long id, String ownerEmail) {
    SecureLink link = findOwnedLink(id, ownerEmail);

    link.setStatus(LinkStatus.ACTIVE);

    return LinkResponse.from(linkRepository.save(link));
}
//This update() method is the edit operation for an existing secure link
@Transactional
//id → which link to modify.
//ownerEmail → the authenticated user.
//req → the new values sent by the frontend.

public LinkResponse update (Long id, String ownerEmail , UpdateLinkRequest req ){
   
    SecureLink link = findOwnedLink(id, ownerEmail);
//This makes sure the new URL is valid.
    validateUrl(req.originalUrl());
    //Check the access limit
  // On ne peut pas fixer une limite inférieure aux accès déjà consommés
    if (req.maxAccesses() != null && req.maxAccesses() < link.getAccessCount()) {
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                "maxAccesses cannot be lower than the current accessCount ("
                        + link.getAccessCount() + ")");
    }
    //Check the password instructions
    //hasNewPassword means:Did the user provide a new password?
    boolean hasNewPassword = req.password() != null && !req.password().isBlank();
    //remove means:Did the user explicitly ask to remove the password?
boolean remove =
        Boolean.TRUE.equals(req.removePassword());
        //. Don't allow contradictory requests
         if (hasNewPassword && remove) {
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                "Provide either a new password or removePassword, not both");
    }
    //Update the normal fields     Now the actual modifications happen.

//You update:
//- URL
//- expiration date
//- maximum accesses

//removes unnecessary spaces around the URL.
    link.setOriginalUrl(req.originalUrl().trim());
link.setExpiresAt(req.expiresAt());
link.setMaxAccesses(req.maxAccesses());

//Change the password if requested
if (hasNewPassword) {
        link.setPasswordHash(passwordEncoder.encode(req.password()));
    } else if (remove) {
        link.setPasswordHash(null);
    }
    // sinon : le mot de passe actuel est conservé

     // Un lien devenu EXPIRED (date dépassée ou limite atteinte) redevient actif
    // si la modification lève la cause. Un lien DISABLED reste DISABLED :
    // seul enable() le réactive.
    if (link.getStatus() == LinkStatus.EXPIRED) {
        boolean dateOk = link.getExpiresAt() == null
                || link.getExpiresAt().isAfter(java.time.LocalDateTime.now());
        boolean limitOk = link.getMaxAccesses() == null
                || link.getAccessCount() < link.getMaxAccesses();
        if (dateOk && limitOk) {
            link.setStatus(LinkStatus.ACTIVE);
        }
    }

    return LinkResponse.from(linkRepository.save(link));
}



// Soft-delete a link: preserve the database row and its history
//This link has been deleted by the user, but we preserve its database record.
@Transactional
public void delete(Long id, String ownerEmail) {
    SecureLink link = findOwnedLink(id, ownerEmail);

    link.setDeletedAt(java.time.LocalDateTime.now());

    linkRepository.save(link);
}
//This is a private helper method. only yhis service use it 
       private User findUser(String email) {
        return userRepository.findByEmail(email)
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.UNAUTHORIZED, "User not found"));
    }
//Its purpose is to ensure that the URL is an acceptable web URL.
 // Seuls http et https sont acceptés (refuse javascript:, file:, data:...)
    private void validateUrl(String url) {
        try {
            URI uri = URI.create(url.trim());
            String scheme = uri.getScheme();
            if (scheme == null
                    || !(scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"))
                    || uri.getHost() == null) {
                throw new IllegalArgumentException();
            }
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST, "originalUrl must be a valid http(s) URL");
        }
    }
//Now the most security-sensitive method:Its job is to generate the random identifier for a SecureShare link.
   // 32 octets aléatoires = 256 bits, base64 URL-safe (43 caractères)
    private String generateUniqueToken() {
        String token;
        //Generate a token at least once.
        do {
            byte[] bytes = new byte[32];
            RANDOM.nextBytes(bytes);
            token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
            //If that token already exists in the database, generate another one.
        } while (linkRepository.existsByToken(token));
        return token;
    }

    //une méthode privée pour vérifier que le lien appartient bien à l'utilisateur connecté
private SecureLink findOwnedLink(Long id, String ownerEmail) {
    User owner = findUser(ownerEmail);

    return linkRepository
            .findByIdAndCreatedByAndDeletedAtIsNull(id, owner)
            .orElseThrow(() -> new ResponseStatusException(
                    HttpStatus.NOT_FOUND, "Link not found"));
}
}
