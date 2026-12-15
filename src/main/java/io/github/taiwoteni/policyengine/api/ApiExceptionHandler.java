package io.github.taiwoteni.policyengine.api;

import io.github.taiwoteni.policyengine.policy.PolicyException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice
class ApiExceptionHandler {

    @ExceptionHandler(ApiException.class)
    ResponseEntity<ProblemDetail> handle(ApiException e) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(e.status(), e.getMessage());
        problem.setTitle(e.title());
        e.properties().forEach(problem::setProperty);
        return ResponseEntity.status(e.status()).body(problem);
    }

    /** A policy document that does not parse: 422 with every problem listed. */
    @ExceptionHandler(PolicyException.class)
    ResponseEntity<ProblemDetail> handle(PolicyException e) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(
                HttpStatus.UNPROCESSABLE_CONTENT,
                "The policy document has " + e.problems().size() + " problem(s).");
        problem.setTitle("Invalid policy");
        problem.setProperty("problems", e.problems());
        return ResponseEntity.unprocessableContent().body(problem);
    }
}
