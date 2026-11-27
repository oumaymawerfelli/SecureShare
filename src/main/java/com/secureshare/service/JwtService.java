package com.secureshare.service;

//These come from the JJWT library.

//represents the information stored inside the JWT.
import io.jsonwebtoken.Claims;
//is the main class used to create and parse JWTs.
import io.jsonwebtoken.Jwts;
//helps create cryptographic keys.
import io.jsonwebtoken.security.Keys;

//Create and manage an instance of this class for me
import org.springframework.stereotype.Service;
import org.springframework.beans.factory.annotation.Value;

//represents the secret cryptographic key used to sign and verify your JWTs.
import javax.crypto.SecretKey;
//cryptographic operations work with bytes.
import java.nio.charset.StandardCharsets;
import java.util.Date;



@Service 
public class JwtService {

//This is the cryptographic key used to sign and verify JWTs.
     private final SecretKey secretKey;
     //This is the expiration time for the JWTs, in milliseconds.
    private final long expiration;

    public JwtService (
           @Value("${jwt.secret}") String secret,
        @Value ("${jwt.expiration}") long expiration){

  System.out.println("JWT SECRET LENGTH = " + secret.length());

            //This key is what your JWT system uses for cryptographic signing.
            //An HMAC Key is a secret cryptographic value combined with a message and a hash function (like SHA-256) to create a unique signature that verifies data integrity and authenticity
            this.secretKey = Keys.hmacShaKeyFor( secret.getBytes(StandardCharsets.UTF_8));
            this.expiration = expiration;
        }
    public String generateToken (String email){
        Date now = new Date();
        Date expirationDate = new Date(now.getTime()+ expiration);
        //"I want to construct a JWT."
        //Then you add information to it.
        return Jwts.builder()
        //This sets the JWT's subject.
        .subject(email)
        //This adds the time at which the token was created
        .issuedAt(now)
        //This adds the expiration time.
        .expiration(expirationDate)
        //Sign this JWT using my secret key
        .signWith(secretKey)
        //This converts the JWT object into the actual String that you send to the client.
        .compact();

        //The resulting JWT has three parts: HEADER + PAYLOAD + SIGNATURE The signature is what allows your server to detect modification.
        //  and the payload contains the information you want to store in the token, like the user's email.  and the header contains metadata about the token, like the algorithm used to sign it.

    }
    //This does almost the opposite.But it also verifies the JWT.
        public String extractEmail(String token) {
        //I want to read this JWT
        Claims claims = Jwts.parser()
        //This tells the parser to use my secret key to verify the JWT's signature.
                .verifyWith(secretKey)
                //This creates the JWT parser with your verification configuration.
                .build()
                //This reads the JWT.It also verifies its signature.If the token has been modified, verification fails.
                //If the token is expired, parsing/validation also fails based on the registered expiration claim.
                //So you don't simply "decode" the token.
                .parseSignedClaims(token)
                //The payload contains the JWT claims.
                .getPayload();
// now you are retrieving the subject claim, which is the email address you stored in the token when you created it. This is the information you want to extract from the JWT.
        return claims.getSubject();
    }
}
