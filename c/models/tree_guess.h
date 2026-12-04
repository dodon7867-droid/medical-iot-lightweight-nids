


    // !!! This file is generated using emlearn !!!

    #include <stdint.h>
    

static inline int32_t tree_guess_tree_0(const float *features, int32_t features_length) {
          if (features[1] <= 0.500000f) {
              if (features[2] <= 3.000000f) {
                  if (features[6] <= 2.500000f) {
                      if (features[3] <= 254.500000f) {
                          return 1;
                      } else {
                          return 0;
                      }
                  } else {
                      if (features[5] <= 121.000000f) {
                          if (features[5] <= 52.500000f) {
                              if (features[3] <= 78.500000f) {
                                  if (features[6] <= 5.500000f) {
                                      return 1;
                                  } else {
                                      return 1;
                                  }
                              } else {
                                  return 0;
                              }
                          } else {
                              if (features[4] <= 0.500000f) {
                                  return 1;
                              } else {
                                  return 1;
                              }
                          }
                      } else {
                          return 1;
                      }
                  }
              } else {
                  if (features[5] <= 8.500000f) {
                      return 0;
                  } else {
                      return 0;
                  }
              }
          } else {
              if (features[1] <= 1.500000f) {
                  return 0;
              } else {
                  return 0;
              }
          }
        }
        

int32_t tree_guess_predict(const float *features, int32_t features_length) {

        int32_t votes[2] = {0,};
        int32_t _class = -1;

        _class = tree_guess_tree_0(features, features_length); votes[_class] += 1;
    
        int32_t most_voted_class = -1;
        int32_t most_voted_votes = 0;
        for (int32_t i=0; i<2; i++) {

            if (votes[i] > most_voted_votes) {
                most_voted_class = i;
                most_voted_votes = votes[i];
            }
        }
        return most_voted_class;
    }
    

int tree_guess_predict_proba(const float *features, int32_t features_length, float *out, int out_length) {

        int32_t _class = -1;

        for (int i=0; i<out_length; i++) {
            out[i] = 0.0f;
        }

        _class = tree_guess_tree_0(features, features_length); out[_class] += 1.0f;
    
        // compute mean
        for (int i=0; i<out_length; i++) {
            out[i] = out[i] / 1;
        }
        return 0;
    }
    