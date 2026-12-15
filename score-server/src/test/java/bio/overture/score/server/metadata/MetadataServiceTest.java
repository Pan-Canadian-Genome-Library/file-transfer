package bio.overture.score.server.metadata;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.fail;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import bio.overture.score.server.config.PCGLAuthZConfig;
import bio.overture.score.server.exception.IdNotFoundException;
import bio.overture.score.server.security.authz.AuthZRestClient;
import lombok.val;
import org.junit.Before;
import org.junit.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.client.ExpectedCount;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestTemplate;

public class MetadataServiceTest {

  private static final String METADATA_URL = "http://song.example.com";
  private static final String SERVICE_ID = "score";
  private static final String EXPIRED_TOKEN = "expired-service-token";
  private static final String FRESH_TOKEN = "fresh-service-token";
  private static final String OBJECT_ID = "object-1";
  private static final String STUDY_ID = "STUDY-1";
  private static final String ENTITY_URL = METADATA_URL + "/entities/" + OBJECT_ID;
  private static final String FILE_URL =
      METADATA_URL + "/studies/" + STUDY_ID + "/files/" + OBJECT_ID;
  private static final String ENTITY_BODY =
      "{\"id\":\"" + OBJECT_ID + "\",\"projectCode\":\"" + STUDY_ID + "\"}";
  private static final String FILE_BODY =
      "{\"objectId\":\"" + OBJECT_ID + "\",\"studyId\":\"" + STUDY_ID + "\"}";

  private AuthZRestClient authZRestClient;
  private MetadataService metadataService;
  private MockRestServiceServer metadataServer;

  @Before
  public void beforeEach() {
    authZRestClient = mock(AuthZRestClient.class);
    // The first request is sent with the cached token. Once that token is cleared, the retry is
    // sent with a newly fetched token.
    when(authZRestClient.getServiceVerificationToken()).thenReturn(EXPIRED_TOKEN, FRESH_TOKEN);

    val authZConfig = new PCGLAuthZConfig();
    authZConfig.setServiceId(SERVICE_ID);

    metadataService = new MetadataService(authZRestClient);
    ReflectionTestUtils.setField(metadataService, "pcglAuthZConfig", authZConfig);
    ReflectionTestUtils.setField(metadataService, "metadataUrl", METADATA_URL);

    val restTemplate = (RestTemplate) ReflectionTestUtils.getField(metadataService, "restTemplate");
    metadataServer = MockRestServiceServer.bindTo(restTemplate).build();
  }

  private void expectRejectedThenSuccess(String url, HttpStatus rejectedStatus, String body) {
    metadataServer
        .expect(ExpectedCount.once(), requestTo(url))
        .andExpect(header("X-Service-Token", EXPIRED_TOKEN))
        .andRespond(withStatus(rejectedStatus));
    metadataServer
        .expect(ExpectedCount.once(), requestTo(url))
        .andExpect(header("X-Service-Token", FRESH_TOKEN))
        .andExpect(header("X-Service-Id", SERVICE_ID))
        .andRespond(withSuccess(body, MediaType.APPLICATION_JSON));
  }

  @Test
  public void getEntity_forbidden_clearsTokenAndRetries() {
    expectRejectedThenSuccess(ENTITY_URL, HttpStatus.FORBIDDEN, ENTITY_BODY);

    val entity = metadataService.getEntity(OBJECT_ID);

    assertEquals(STUDY_ID, entity.getProjectCode());
    verify(authZRestClient, times(1)).clearServiceVerificationToken();
    metadataServer.verify();
  }

  @Test
  public void getEntity_unauthorized_clearsTokenAndRetries() {
    expectRejectedThenSuccess(ENTITY_URL, HttpStatus.UNAUTHORIZED, ENTITY_BODY);

    val entity = metadataService.getEntity(OBJECT_ID);

    assertEquals(STUDY_ID, entity.getProjectCode());
    verify(authZRestClient, times(1)).clearServiceVerificationToken();
    metadataServer.verify();
  }

  @Test
  public void getEntity_forbiddenOnRetry_throwsForbidden() {
    metadataServer
        .expect(ExpectedCount.twice(), requestTo(ENTITY_URL))
        .andRespond(withStatus(HttpStatus.FORBIDDEN));

    try {
      metadataService.getEntity(OBJECT_ID);
      fail("Expected HttpClientErrorException");
    } catch (HttpClientErrorException e) {
      assertEquals(HttpStatus.FORBIDDEN, e.getStatusCode());
    }

    verify(authZRestClient, times(2)).clearServiceVerificationToken();
    metadataServer.verify();
  }

  @Test
  public void getEntity_notFound_doesNotClearTokenOrRetry() {
    metadataServer
        .expect(ExpectedCount.once(), requestTo(ENTITY_URL))
        .andRespond(withStatus(HttpStatus.NOT_FOUND));

    try {
      metadataService.getEntity(OBJECT_ID);
      fail("Expected IdNotFoundException");
    } catch (IdNotFoundException e) {
      // Expected: a missing entity is reported without refreshing the service token.
    }

    verify(authZRestClient, never()).clearServiceVerificationToken();
    metadataServer.verify();
  }

  @Test
  public void getFile_forbidden_clearsTokenAndRetries() {
    expectRejectedThenSuccess(FILE_URL, HttpStatus.FORBIDDEN, FILE_BODY);

    val file = metadataService.getFile(STUDY_ID, OBJECT_ID);

    assertEquals(OBJECT_ID, file.getObjectId());
    verify(authZRestClient, times(1)).clearServiceVerificationToken();
    metadataServer.verify();
  }
}
